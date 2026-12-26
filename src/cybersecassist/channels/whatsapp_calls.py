"""Appels WhatsApp entrants, un appel à la fois. Seul le numéro lié de démonstration est autorisé."""
import asyncio
import io
import logging
import os
import re
import time
import wave
from collections import deque
from fractions import Fraction

import av
import httpx
import numpy as np
from aiortc import AudioStreamTrack, RTCConfiguration, RTCPeerConnection, RTCSessionDescription
from aiortc.mediastreams import MediaStreamError

from cybersecassist.agent.reading import spoken_text, synthesize
from cybersecassist.agent.speech import transcribe
from cybersecassist.api import store
from cybersecassist.channels import whatsapp
from cybersecassist.security.accounts import authorize, open_session

log = logging.getLogger("cybersecassist")
GREETING = ("Bonjour, ici CyberSecAssist. Des services externes transcrivent votre voix. "
            "Évitez les données sensibles. Je vous écoute.")
WAIT = "Je vérifie. Cela peut prendre quelques instants."
REPEAT = "Je n’ai pas compris. Pouvez-vous répéter votre question ?"


def render(text):
    """Décode la synthèse locale en échantillons mono de 20 ms."""
    sound = synthesize(text)
    if not sound:
        raise RuntimeError("Voix indisponible")
    with av.open(io.BytesIO(sound)) as container:
        converter = av.AudioResampler(format="s16", layout="mono", rate=48000)
        return b"".join(out.to_ndarray().tobytes() for frame in container.decode(audio=0)
                        for out in converter.resample(frame))


class Speaker(AudioStreamTrack):
    def __init__(self):
        super().__init__()
        self.samples = memoryview(b"")
        self.pts = 0
        self.deadline = 0
        self.finished = asyncio.Event()

    async def play(self, pcm):
        self.finished.clear()
        self.samples = memoryview(pcm)
        await asyncio.wait_for(self.finished.wait(), 5 + len(pcm) / 96000)

    async def recv(self):
        now = time.monotonic()
        await asyncio.sleep(max(0, self.deadline - now))
        self.deadline = max(now, self.deadline) + 0.020
        data = self.samples[:1920].tobytes()
        self.samples = self.samples[1920:]
        if not self.samples:
            self.finished.set()
        frame = av.AudioFrame(format="s16", layout="mono", samples=960)
        frame.planes[0].update(data.ljust(1920, b"\0"))
        frame.pts, frame.time_base, frame.sample_rate = self.pts, Fraction(1, 48000), 48000
        self.pts += 960
        return frame


async def listen(track, frames):
    """Drainer aussi pendant la réponse pour ne pas retranscrire l’écho ou de vieux paquets."""
    converter = av.AudioResampler(format="s16", layout="mono", rate=16000, frame_size=320)
    while True:
        for frame in converter.resample(await track.recv()):
            if frames.full():
                frames.get_nowait()
            frames.put_nowait(frame.to_ndarray().reshape(-1))


async def question(frames):
    # 240 ms de préambule, fin après une seconde de silence ou 30 secondes de parole.
    while not frames.empty():
        frames.get_nowait()
    before = deque(maxlen=12)
    recorded = []
    voiced = quiet = 0
    while len(recorded) < 1500:
        # Un téléphone peut cesser d’envoyer des paquets pendant un silence (DTX).
        try:
            block = await asyncio.wait_for(frames.get(), 1.1) if recorded else await frames.get()
        except TimeoutError:
            if voiced >= 10:
                break
            recorded.clear()
            before.clear()
            voiced = 0
            continue
        active = np.mean(block.astype(np.float32) ** 2) > 320 ** 2
        quiet = 0 if active else quiet + 1
        if not recorded:
            before.append(block)
            if not active:
                continue
            recorded.extend(before)
        else:
            recorded.append(block)
        voiced += int(active)
        if quiet >= 50:
            if voiced >= 10:
                break
            recorded.clear()
            before.clear()
            voiced = 0
    out = io.BytesIO()
    with wave.open(out, "wb") as wav:
        wav.setparams((1, 2, 16000, 0, "NONE", ""))
        wav.writeframes(np.concatenate(recorded).astype("<i2").tobytes())
    return out.getvalue()


class IncomingCalls:
    def __init__(self, path, jobs, transport=None):
        self.path, self.jobs, self.transport = path, jobs, transport
        self.caller = os.getenv("WHATSAPP_DEMO_CALLER", "").strip().lstrip("+")
        self.active = {}
        self.prompts = {}

    def receive(self, payload, config):
        # Appelé seulement après vérification de la signature Meta.
        if not re.fullmatch(r"[1-9]\d{6,14}", self.caller):
            return
        for entry in payload.get("entry", []):
            for change in entry.get("changes", []):
                value = change.get("value") or {}
                if change.get("field") != "calls" or str((value.get("metadata") or {}).get("phone_number_id")) != config["PHONE_NUMBER_ID"]:
                    continue
                for call in value.get("calls") or []:
                    key = call.get("id")
                    if not isinstance(key, str) or not key:
                        continue
                    if call.get("event") == "terminate":
                        if key in self.active:
                            self.active[key].cancel()
                        continue
                    if (call.get("event") != "connect" or call.get("direction") != "USER_INITIATED"
                            or str(call.get("from", "")).lstrip("+") != self.caller or self.active):
                        continue
                    session = call.get("session") or {}
                    if session.get("sdp_type") != "offer" or not isinstance(session.get("sdp"), str):
                        continue
                    task = asyncio.create_task(self.run(config, key, session["sdp"]))
                    self.active[key] = task
                    task.add_done_callback(lambda _, k=key: self.active.pop(k, None))

    async def close(self):
        tasks = list(self.active.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def run(self, config, key, offer):
        url = f"{whatsapp.GRAPH}/{config['VERSION']}/{config['PHONE_NUMBER_ID']}/calls"
        async with httpx.AsyncClient(transport=self.transport, timeout=8,
                                     headers={"Authorization": "Bearer " + config["ACCESS_TOKEN"]}) as http:
            async def signal(action, **extra):
                response = await http.post(url, json={"messaging_product": "whatsapp", "call_id": key,
                                                      "action": action, **extra})
                response.raise_for_status()

            uid = whatsapp._linked_uid(self.path, self.caller)
            if not uid or not whatsapp._first_delivery(self.path, "call:" + key):
                return
            peer = RTCPeerConnection(RTCConfiguration(iceServers=[]))
            speaker = Speaker()
            connected = asyncio.Event()
            tasks = []
            accepted = False

            @peer.on("connectionstatechange")
            def state_changed():
                if peer.connectionState in ("connected", "failed", "closed"):
                    connected.set()

            try:
                token = open_session(self.path, uid, 660)
                authorize(self.path, token, "session")
                async with asyncio.timeout(20):
                    await peer.setRemoteDescription(RTCSessionDescription(sdp=offer, type="offer"))
                    track = next(r.track for r in peer.getReceivers() if r.track and r.track.kind == "audio")
                    peer.addTrack(speaker)
                    await peer.setLocalDescription(await peer.createAnswer())
                    answer = {"sdp_type": "answer", "sdp": peer.localDescription.sdp}
                    await signal("pre_accept", session=answer)
                    accepted = True
                    await signal("accept", session=answer)
                    await connected.wait()
                    if peer.connectionState != "connected":
                        raise ConnectionError("WebRTC")
                log.info("Appel WhatsApp connecté")
                frames = asyncio.Queue(maxsize=40)
                tasks = [asyncio.create_task(listen(track, frames)),
                         asyncio.create_task(self.converse(frames, speaker, uid, token))]
                done, _ = await asyncio.wait(tasks, timeout=600, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
            except asyncio.CancelledError:
                accepted = False  # Meta a déjà annoncé la fin de l’appel.
                raise
            except MediaStreamError:
                pass
            except Exception as exc:
                log.warning("Appel WhatsApp interrompu : %s", whatsapp.reason(exc))
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await peer.close()
                if accepted:
                    try:
                        await signal("terminate")
                    except httpx.HTTPError as exc:
                        log.info("Fin d’appel WhatsApp : %s", whatsapp.reason(exc))

    async def say(self, speaker, text):
        if text in self.prompts:
            pcm = self.prompts[text]
        else:
            pcm = await asyncio.to_thread(render, text)
            if text in (GREETING, WAIT, REPEAT):
                self.prompts[text] = pcm
        await speaker.play(pcm)

    async def converse(self, frames, speaker, uid, token):
        await self.say(speaker, GREETING)
        while whatsapp._linked_uid(self.path, self.caller) == uid:
            try:
                audio = await asyncio.wait_for(question(frames), 65)
            except TimeoutError:
                return
            try:
                text = await asyncio.to_thread(transcribe, audio)
            except (ValueError, RuntimeError):
                await self.say(speaker, REPEAT)
                continue
            if text.lower().strip(" .!?") in ("au revoir", "raccroche", "fin de l'appel", "fin de l’appel"):
                await self.say(speaker, "Au revoir.")
                return
            authorize(self.path, token, "session")
            identifier = store.add(self.path, uid, {"question": text, "attachments": [], "channel": "whatsapp"})
            loop = asyncio.get_running_loop()
            result = loop.create_future()

            def deliver(outcome, future=result):
                if not future.done():
                    future.set_result(outcome)

            self.jobs.submit(identifier, token, text, None, None,
                             lambda outcome: loop.call_soon_threadsafe(deliver, outcome))
            await self.say(speaker, WAIT)
            outcome = await asyncio.wait_for(result, 150)
            if whatsapp._linked_uid(self.path, self.caller) != uid:
                return
            authorize(self.path, token, "session")
            reply = spoken_text(outcome["result"]) if outcome["result"] else "Analyse indisponible. Veuillez réessayer."
            reply = reply.replace("La suite est dans la réponse écrite.", "La suite est dans votre historique.")
            await self.say(speaker, reply)
