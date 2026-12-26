import unittest
from unittest.mock import patch

import httpx
from starlette.testclient import TestClient

from cybersecassist.channels.whatsapp_relay import MAX_PAYLOAD, PATH, app


class RelayTests(unittest.TestCase):
    def test_only_webhook_is_reachable(self):
        with TestClient(app, follow_redirects=False) as client:
            for path in ("/", "/api/me", "/api/signup", PATH + "/", "/assets/index.js"):
                self.assertEqual(client.get(path).status_code, 404)
            self.assertEqual(client.put(PATH).status_code, 405)
            self.assertEqual(client.post(PATH, content=b"a" * (MAX_PAYLOAD + 1)).status_code, 413)

    def test_raw_signature_body_and_challenge(self):
        requests = []

        def backend(request):
            requests.append(request)
            return httpx.Response(200, content=b"123")

        upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend))
        with TestClient(app) as client, patch("cybersecassist.channels.whatsapp_relay.httpx.AsyncClient", return_value=upstream):
            response = client.get(PATH + "?hub.challenge=123&hub.verify_token=abc&hub.mode=subscribe&other=xyz",
                                  headers={"Cookie": "private=value", "Host": "example.org"})
            self.assertEqual(response.text, "123")
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertEqual(requests[0].url.host, "127.0.0.1")
            self.assertEqual(requests[0].url.path, PATH)
            self.assertNotIn("cookie", requests[0].headers)
            self.assertEqual(dict(requests[0].url.params), {"hub.challenge": "123", "hub.verify_token": "abc", "hub.mode": "subscribe"})

        upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend))
        body = b'{ "entry" : [] }\n'
        with TestClient(app) as client, patch("cybersecassist.channels.whatsapp_relay.httpx.AsyncClient", return_value=upstream):
            self.assertEqual(client.post(PATH, content=body, headers={"X-Hub-Signature-256": "sha256=example"}).status_code, 200)
            self.assertEqual(requests[-1].content, body)
            self.assertEqual(requests[-1].headers["x-hub-signature-256"], "sha256=example")
