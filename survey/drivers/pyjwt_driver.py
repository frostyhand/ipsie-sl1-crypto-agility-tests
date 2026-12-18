import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fakeclock  # noqa: E402

fakeclock.install()

import jwt  # noqa: E402

URL, AUD = os.environ["JWKS_URL"], os.environ["AUD"]
client = jwt.PyJWKClient(URL)  # library defaults


def handle(msg):
    if msg["op"] == "ping":
        return {"ok": True, "fake": True, "version": jwt.__version__}
    if msg["op"] == "advance":
        fakeclock.advance(msg["ms"] / 1000)
        return {"ok": True}
    if msg["op"] == "verify":
        try:
            key = client.get_signing_key_from_jwt(msg["token"])
            jwt.decode(msg["token"], key.key, algorithms=["RS256"], audience=AUD,
                       options={"verify_iat": False})
            return {"ok": True}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}


for line in sys.stdin:
    print(json.dumps(handle(json.loads(line))), flush=True)
