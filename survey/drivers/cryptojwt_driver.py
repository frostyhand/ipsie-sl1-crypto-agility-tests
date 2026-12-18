import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fakeclock  # noqa: E402

fakeclock.install()

import cryptojwt  # noqa: E402
from cryptojwt.jws.jws import factory  # noqa: E402
from cryptojwt.key_jar import KeyJar  # noqa: E402

URL, ISSUER = os.environ["JWKS_URL"], os.environ["ISSUER"]
kj = KeyJar()
kj.add_url(ISSUER, URL)  # KeyBundle defaults


def handle(msg):
    if msg["op"] == "ping":
        return {"ok": True, "fake": True, "version": cryptojwt.__version__}
    if msg["op"] == "advance":
        fakeclock.advance(msg["ms"] / 1000)
        return {"ok": True}
    if msg["op"] == "verify":
        try:
            jws = factory(msg["token"])
            keys = kj.get_jwt_verify_keys(jws.jwt)
            if not keys:
                return {"ok": False, "error": "no matching key"}
            jws.verify_compact(msg["token"], keys)
            return {"ok": True}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}


for line in sys.stdin:
    print(json.dumps(handle(json.loads(line))), flush=True)
