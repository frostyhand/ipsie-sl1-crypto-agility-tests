import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fakeclock  # noqa: E402

fakeclock.install()

import google.auth  # noqa: E402
import google.auth.transport.requests  # noqa: E402
from google.oauth2 import id_token  # noqa: E402

URL, AUD = os.environ["JWKS_URL"], os.environ["AUD"]
request = google.auth.transport.requests.Request()  # library default transport, no cache


def handle(msg):
    if msg["op"] == "ping":
        return {"ok": True, "fake": True, "version": google.auth.__version__}
    if msg["op"] == "advance":
        fakeclock.advance(msg["ms"] / 1000)
        return {"ok": True}
    if msg["op"] == "verify":
        try:
            id_token.verify_token(msg["token"], request, audience=AUD, certs_url=URL,
                                  clock_skew_in_seconds=10 ** 7)
            return {"ok": True}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}


for line in sys.stdin:
    print(json.dumps(handle(json.loads(line))), flush=True)
