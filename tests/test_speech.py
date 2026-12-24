"""Transcription : contrôle du son, services dans l’ordre, phrases inventées. Aucun appel réseau."""
import array
import io
import os
import subprocess
import sys
import unittest
import wave
from unittest.mock import patch

import httpx

from cybersecassist.agent import reading, speech


def sound(peak=8000, seconds=1, rate=16000):
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(rate)
        out.writeframes(array.array("h", [peak, -peak] * (rate * seconds // 2)).tobytes())
    return buffer.getvalue()


def whisper(text, silence=0.0):
    return httpx.Response(200, json={"text": text, "segments": [{"text": text, "no_speech_prob": silence}]})


def gemini(text):
    return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})


class SpeechTests(unittest.TestCase):
    def setUp(self):
        self.responses, self.requests = [], []

        def post(url, **options):
            self.requests.append((url, options))
            response = self.responses.pop(0)
            if isinstance(response, Exception):
                raise response
            return response
        for patcher in (patch.dict(os.environ, {"GROQ_API_KEY": "cle-factice", "GEMINI_API_KEY": "autre"}), patch.object(speech.httpx, "post", post)):
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ("CYBERSEC_PROVIDERS", "CYBERSEC_SPEECH_MODEL", "CYBERSEC_API_URL"):
            os.environ.pop(name, None)
        speech.COOLDOWN.clear()
        self.addCleanup(speech.COOLDOWN.clear)

    def test_text_comes_from_groq_and_cve_is_written_for_the_tools(self):
        self.responses = [whisper(" La faille CVE 2024-3400 est-elle exploitée ?")]
        self.assertEqual(speech.transcribe(sound()), "La faille CVE-2024-3400 est-elle exploitée ?")
        url, options = self.requests[0]
        self.assertTrue(url.endswith("/audio/transcriptions"))
        self.assertEqual(options["data"]["model"], "whisper-large-v3")
        self.assertNotIn("cle-factice", url + str(options["data"]))

    def test_silence_long_or_unknown_files_are_never_sent(self):
        for content in (sound(peak=20), sound(seconds=0), sound(seconds=130, rate=8000), b"RIFF0000WAVEabc", b"MZ", b"", b"OggS" + bytes(speech.MAX_BYTES)):
            with self.assertRaises(ValueError):
                speech.transcribe(content)
        self.assertEqual(self.requests, [])

    def test_invented_or_unlikely_speech_is_refused(self):
        for answer in (whisper("Thank you."), whisper("Sous-titres réalisés par la communauté d’Amara.org"), whisper("Bonjour", 0.9), whisper(" ... ")):
            self.responses = [answer]
            with self.assertRaisesRegex(ValueError, "Aucune parole"):
                speech.transcribe(sound())
        self.responses = [whisper("Thank you for your help, I clicked on a link")]
        self.assertIn("clicked", speech.transcribe(sound()))

    def test_gemini_takes_over_and_a_limited_service_is_left_alone(self):
        self.responses = [httpx.Response(429, headers={"retry-after": "90"}), gemini("Bonjour à tous"), gemini("Encore")]
        self.assertEqual(speech.transcribe(sound()), "Bonjour à tous")
        self.assertEqual(speech.transcribe(sound()), "Encore")
        self.assertEqual(sum("groq" in url for url, _ in self.requests), 1)
        self.assertEqual(self.requests[1][1]["json"]["messages"][0]["content"][1]["input_audio"]["format"], "wav")

    def test_failure_everywhere_is_explained(self):
        self.responses = [httpx.ConnectError("x"), httpx.Response(200, text="pas du JSON")]
        with self.assertRaisesRegex(RuntimeError, "indisponible"):
            speech.transcribe(sound())
        with patch.dict(os.environ, {"CYBERSEC_PROVIDERS": "groq"}):
            self.responses = [httpx.Response(500)]
            with self.assertRaises(RuntimeError):
                speech.transcribe(sound())
        self.assertFalse(any("google" in url for url, _ in self.requests[2:]))


class ReadingTests(unittest.TestCase):
    result = {"severity": {"label": "Moyenne"}, "category_label": "Hameçonnage", "uncertainties": ["L’heure du clic."],
              "answer": "1. Ne cliquez pas sur https://paie.test/a?b=c dans l’e-mail.\n2. **Prévenez** l’équipe."}

    def test_text_is_made_for_listening(self):
        self.assertEqual(reading.spoken_text(self.result).splitlines(), [
            "Hameçonnage. Gravité moyenne, à confirmer par un analyste.", "1 : Ne cliquez pas sur paie.test dans l’e-mail.",
            "2 : Prévenez l’équipe.", "Ce qui reste à vérifier : L’heure du clic."])
        english = reading.spoken_text({**self.result, "answer": "1. Do not click on the link.", "uncertainties": []})
        self.assertEqual(english, "1 : Do not click on the link.")
        long = reading.spoken_text({**self.result, "answer": "Ne cliquez pas sur le lien. " * 300})
        self.assertLess(len(long), reading.MAX_TEXT + 60)
        self.assertTrue(long.endswith("réponse écrite."))

    def test_missing_voice_or_failure_gives_none(self):
        with patch.object(reading.sys, "platform", "linux"):
            self.assertIsNone(reading.synthesize("Bonjour"))
        with patch.object(reading.sys, "platform", "win32"), patch.object(reading.subprocess, "CREATE_NO_WINDOW", 0, create=True):
            for effect in (subprocess.TimeoutExpired("x", 1), OSError(), [subprocess.CompletedProcess([], 3, b"", b"")]):
                with patch.object(reading.subprocess, "run", side_effect=effect):
                    self.assertIsNone(reading.synthesize("Bonjour"))

    @unittest.skipUnless(sys.platform == "win32", "Voix de Windows.")
    def test_real_voice_is_an_opus_message_and_text_is_never_a_command(self):
        import soundfile
        content = reading.synthesize("Bonjour l’équipe. $(exit 7) `n '; exit 7 #")
        if content is None:
            self.skipTest("Aucune voix française installée.")
        details = soundfile.info(io.BytesIO(content))
        self.assertEqual((content[:4], details.subtype, details.channels), (b"OggS", "OPUS", 1))
        self.assertGreater(details.duration, 1)


if __name__ == "__main__":
    unittest.main()
