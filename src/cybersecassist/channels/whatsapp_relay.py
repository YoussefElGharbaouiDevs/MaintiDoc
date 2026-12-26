"""Relais local pour le tunnel HTTPS de test. N'expose aucune route de l'interface."""
import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from cybersecassist.settings import env

PATH = "/channels/whatsapp/webhook"
MAX_PAYLOAD = 3 * 1024 * 1024


async def relay(request: Request):
    if request.method not in {"GET", "POST"}:
        return Response(status_code=405)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_PAYLOAD:
            return Response(status_code=413)
        body.extend(chunk)
    # Ne relayer ni les cookies ni le chemin ni l'hôte fournis par le client.
    url = f"http://127.0.0.1:{int(env('PORT', '8000'))}{PATH}"
    headers = {"X-Hub-Signature-256": request.headers.get("x-hub-signature-256", ""),
               "Content-Type": "application/json", "X-Forwarded-For": "webhook"}
    params = {k: request.query_params[k] for k in ("hub.mode", "hub.verify_token", "hub.challenge")
              if request.method == "GET" and k in request.query_params}
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
            result = await client.request(request.method, url, params=params, content=bytes(body), headers=headers)
    except httpx.HTTPError:
        return Response(status_code=502)
    return Response(result.content if result.is_success else b"", status_code=result.status_code,
                    media_type="text/plain", headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


app = Starlette(routes=[Route(PATH, relay, methods=["GET", "POST"])])
app.router.redirect_slashes = False

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8787, proxy_headers=False, access_log=False, server_header=False)
