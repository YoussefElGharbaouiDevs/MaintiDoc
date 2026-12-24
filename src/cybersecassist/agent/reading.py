"""Réponse lue par une voix de Windows, sur cette machine, puis encodée en Opus pour une messagerie. Rien n’est envoyé pour créer la voix."""
import base64
import io
import logging
import re
import subprocess
import sys

from cybersecassist.agent.model import in_english

log = logging.getLogger("cybersecassist")
MAX_TEXT = 2500  # Environ trois minutes ; la réponse écrite reste complète.
TIMEOUT = 40
# Le texte arrive par l’entrée standard : il n’est jamais interprété comme une commande ni visible dans la liste des processus.
SCRIPT = """
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Speech
$lines = [Console]::In.ReadToEnd().Trim() -split "`n"
$text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($lines[1].Trim()))
$speaker = New-Object System.Speech.Synthesis.SpeechSynthesizer
$voice = $speaker.GetInstalledVoices() | Where-Object { $_.Enabled -and $_.VoiceInfo.Culture.TwoLetterISOLanguageName -eq $lines[0].Trim() } | Select-Object -First 1
if (-not $voice) { exit 3 }
$speaker.SelectVoice($voice.VoiceInfo.Name)
$sound = New-Object System.IO.MemoryStream
$format = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo(24000, [System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen, [System.Speech.AudioFormat.AudioChannel]::Mono)
$speaker.SetOutputToAudioStream($sound, $format)
$speaker.Speak($text)
$speaker.Dispose()
[Console]::Out.Write([Convert]::ToBase64String($sound.ToArray()))
"""


def language(text):
    if len(re.findall(r"[\u0600-\u06ff]", text)) > len(text) / 4:
        return "ar"
    return "en" if in_english(text) else "fr"


def spoken_text(result):
    """Texte à dire : gravité, étapes, points à vérifier. Les sources restent dans la réponse écrite."""
    english = language(result["answer"]) == "en"
    lines = [re.sub(r"^\s*(\d+)[.)]\s*", r"\1 : ", re.sub(r"^\s*[-•]\s*", "", line)).strip() for line in result["answer"].splitlines()]
    if result["severity"] and not english:
        lines.insert(0, f"{result['category_label']}. Gravité {result['severity']['label'].lower()}, à confirmer par un analyste.")
    if result["uncertainties"]:
        lines.append(("Still to be checked: " if english else "Ce qui reste à vérifier : ") + " ".join(result["uncertainties"]))
    text = "\n".join(re.sub(r"[*_`#]", "", re.sub(r"https?://([^\s/?#]+)\S*", r"\1", line)) for line in lines if line)
    if len(text) <= MAX_TEXT:
        return text
    return text[:MAX_TEXT].rsplit(" ", 1)[0] + (". The rest is in the written answer." if english else ". La suite est dans la réponse écrite.")


def synthesize(text):
    """Message vocal OGG Opus, ou None si cette machine n’a pas de voix pour la langue du texte."""
    if sys.platform != "win32":
        return None
    order = f"{language(text)}\n{base64.b64encode(text.encode('utf-8')).decode('ascii')}\n"
    command = base64.b64encode(SCRIPT.encode("utf-16-le")).decode("ascii")
    try:
        done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", command], input=order.encode("ascii"),
                              capture_output=True, timeout=TIMEOUT, creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("Lecture vocale impossible : %s", type(exc).__name__)
        return None
    samples = base64.b64decode(done.stdout.strip()) if done.returncode == 0 else b""
    if not samples:
        log.warning("Lecture vocale impossible : %s", "aucune voix installée pour cette langue" if done.returncode == 3 else f"code {done.returncode}")
        return None
    import numpy
    import soundfile
    buffer = io.BytesIO()
    soundfile.write(buffer, numpy.frombuffer(samples, dtype="<i2"), 24000, format="OGG", subtype="OPUS")
    return buffer.getvalue()
