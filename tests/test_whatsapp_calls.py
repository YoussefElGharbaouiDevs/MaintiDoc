"""Test de deux pairs WebRTC réels sans compte Meta ni microphone."""
import asyncio
import io
import json
import os
import unittest
import wave
from unittest.mock import Mock, patch

import httpx
import numpy as np
from aiortc import RTCConfiguration, RTCPeerConnection, RTCSessionDescription

from cybersecassist.channels import whatsapp_calls as calls


def webhook(key, event, offer="", phone="212600000001"):
    return {"entry": [{"changes": [{"field": "calls", "value": {
        "metadata": {"phone_number_id": "42"},
        "calls": [{"id": key, "from": phone, "direction": "USER_INITIATED", "event": event,
                   "session": {"sdp_type": "offer", "sdp": offer}}]}}]}]}


CONFIG = {"VERSION": "v27.0", "PHONE_NUMBER_ID": "42", "ACCESS_TOKEN": "test"}


class CallingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.enterContext(patch.dict(os.environ, {"WHATSAPP_DEMO_CALLER": "212600000001"}))

    async def test_only_selected_linked_number_and_no_duplicates(self):
        manager = calls.IncomingCalls(None, None)
        manager.receive(webhook("1", "connect", phone="212600000002"), CONFIG)
        manager.receive(webhook("2", "connect"), dict(CONFIG, PHONE_NUMBER_ID="43"))
        self.assertFalse(manager.active)
        with patch.object(calls.whatsapp, "_linked_uid", return_value=None) as lookup:
            for _ in range(2):
                manager.receive(webhook("3", "connect"), CONFIG)
            await manager.active["3"]
            lookup.assert_called_once()
        await manager.close()

    async def test_silence_without_audio_packets_ends_question(self):
        queue = asyncio.Queue()
        task = asyncio.create_task(calls.question(queue))
        await asyncio.sleep(0)
        for _ in range(20):
            queue.put_nowait(np.full(320, 2000, dtype=np.int16))
        audio = await asyncio.wait_for(task, 3)
        with wave.open(io.BytesIO(audio)) as sound:
            self.assertEqual(sound.getnframes(), 6400)

    async def test_offer_audio_and_remote_hangup(self):
        peer = RTCPeerConnection(RTCConfiguration(iceServers=[]))
        self.addAsyncCleanup(peer.close)
        mic = calls.Speaker()
        peer.addTrack(mic)
        await peer.setLocalDescription(await peer.createOffer())
        actions, spoken = [], []
        tone = (np.sin(np.arange(24000) * 0.06) * 8000).astype("<i2").tobytes()

        async def meta(request):
            self.assertEqual(request.url.path, "/v27.0/42/calls")
            data = json.loads(request.content)
            self.assertEqual(data["call_id"], "call1")
            actions.append(data["action"])
            if data["action"] == "pre_accept":
                await peer.setRemoteDescription(RTCSessionDescription(data["session"]["sdp"], "answer"))
            return httpx.Response(200, json={"success": True})

        def render(text):
            spoken.append(text)
            return tone

        def transcribe(content):
            with wave.open(io.BytesIO(content)) as sound:
                self.assertEqual(sound.getframerate(), 16000)
                self.assertEqual(sound.getnchannels(), 1)
                self.assertGreater(sound.getnframes(), 16000)
            return "Un courriel suspect"

        def submit(identifier, token, text, email, photo, done):
            self.assertEqual(text, "Un courriel suspect")
            done({"result": {"answer": "Ne cliquez pas.", "severity": None, "uncertainties": []}})

        jobs = Mock()
        jobs.submit.side_effect = submit
        manager = calls.IncomingCalls(None, jobs, httpx.MockTransport(meta))
        self.addAsyncCleanup(manager.close)
        self.enterContext(patch.object(calls.whatsapp, "_linked_uid", return_value="uid"))
        self.enterContext(patch.object(calls.whatsapp, "_first_delivery", return_value=True))
        self.enterContext(patch.object(calls.store, "add", return_value="id"))
        self.enterContext(patch.multiple(calls, authorize=Mock(), open_session=Mock(), transcribe=transcribe, render=render))
        manager.receive(webhook("call1", "connect", peer.localDescription.sdp), CONFIG)
        task = manager.active["call1"]

        async def heard():
            track = peer.getReceivers()[0].track
            while True:
                frame = await track.recv()
                if np.max(np.abs(frame.to_ndarray())) > 1000:
                    return

        async with asyncio.timeout(15):
            while actions != ["pre_accept", "accept"]:
                self.assertFalse(task.done(), actions)
                await asyncio.sleep(.02)
            await heard()
            await asyncio.sleep(.8)
            await mic.play(tone)
            while len(spoken) < 3:
                self.assertFalse(task.done(), spoken)
                await asyncio.sleep(.05)
            self.assertEqual(spoken, [calls.GREETING, calls.WAIT, "Ne cliquez pas."])
            await heard()
            manager.receive(webhook("call1", "terminate"), CONFIG)
            await asyncio.gather(task, return_exceptions=True)
            self.assertFalse(manager.active)
            self.assertEqual(actions, ["pre_accept", "accept"])
