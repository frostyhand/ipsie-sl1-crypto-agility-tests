"""JWK Set caching and re-fetch survey.

A mock OP serves a JWK Set and counts every fetch. Each library runs behind a small
driver process that reads JSON commands on stdin ("verify", "advance") and answers on
stdout. Every scenario starts a fresh driver, so no cache carries over.

Scenarios:
  A  short_max_age    Cache-Control: max-age=2. Verify, wait 3 s (real time), verify.
                      Does the library fetch again? (honours a short max-age)
  B  long_max_age     Cache-Control: max-age=604800 (7 days). Verify, then step the
                      driver's clock forward and verify at each step. When does the
                      library first fetch again? (fake-clock drivers only)
  C  no_header        No caching headers. Same steps as B. (default lifetime)
  D  unknown_kid      max-age=86400. Verify with k1; 31 s later (fake clock: inside every
                      surveyed library's cache lifetime, past the 30 s cooldowns in jose
                      and PyJWT) the OP adds k2 and signs with it. Accepted? Did the
                      library fetch?
  F  withdrawn_key    No caching headers. The OP publishes k1 and k2, the library caches
                      them, the OP withdraws k1, and the clock moves 24 h + 1 s. Is a token
                      signed with k1 still accepted? (the IPSIE SL1 T2 cache bound)
  E  burst            A fresh instance verifies k1; 31 s later (fake clock), 20 tokens
                      naming kids that do not exist, signed by an unpublished key, arrive
                      over about 2 s. How many fetches?
"""

import base64
import datetime
import ipaddress
import json
import os
import ssl
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
AUD = "survey-client"


def b64u(n: int) -> str:
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Key:
    def __init__(self, kid):
        self.kid = kid
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = self.private.public_key().public_numbers()
        self.jwk = {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
                    "n": b64u(pub.n), "e": b64u(pub.e)}


def _self_signed(cert_path, key_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))


class MockOP:
    def __init__(self):
        self.keys = []
        self.cache_control = None
        self.fetches = 0
        self._lock = threading.Lock()
        op = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path in ("/jwks", "/.well-known/jwks.json"):
                    with op._lock:
                        op.fetches += 1
                        body = json.dumps({"keys": [k.jwk for k in op.keys]}).encode()
                        cc = op.cache_control
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    if cc:
                        self.send_header("Cache-Control", cc)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/.well-known/openid-configuration":
                    body = json.dumps({"issuer": op.issuer, "jwks_uri": op.issuer + "/jwks"}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()
        self.issuer = f"http://127.0.0.1:{self.server.server_address[1]}"

        # A TLS twin on another port, sharing the same state, for libraries that only
        # fetch over https. Its self-signed certificate is trusted by those drivers only.
        self.cert_path = os.path.join(HERE, "results", "mock-op-cert.pem")
        key_path = os.path.join(HERE, "results", "mock-op-key.pem")
        _self_signed(self.cert_path, key_path)
        self.tls_server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.tls_server.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert_path, key_path)
        self.tls_server.socket = ctx.wrap_socket(self.tls_server.socket, server_side=True)
        threading.Thread(target=self.tls_server.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()
        self.tls_base = f"https://127.0.0.1:{self.tls_server.server_address[1]}"

    def reset(self, keys, cache_control):
        with self._lock:
            self.keys = list(keys)
            self.cache_control = cache_control
            self.fetches = 0

    def count(self):
        with self._lock:
            return self.fetches

    def stop(self):
        for srv in (self.server, self.tls_server):
            srv.shutdown()
            srv.server_close()

    def token(self, key, kid=None):
        now = int(time.time())
        claims = {"iss": self.issuer, "sub": "user-1", "aud": AUD,
                  "iat": now, "exp": now + 30 * 86400}
        return jwt.encode(claims, key.private, algorithm="RS256",
                          headers={"kid": kid or key.kid})


class Driver:
    def __init__(self, cmd, env):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, env=env, cwd=HERE)
        self.info = self.send({"op": "ping"})

    def send(self, msg):
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError("driver exited: " + self.p.stderr.read()[-2000:])
        return json.loads(line)

    def verify(self, token):
        return self.send({"op": "verify", "token": token})

    def advance(self, seconds):
        return self.send({"op": "advance", "ms": int(seconds * 1000)})

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


STEPS = [("1 min", 61), ("5 min", 301), ("10 min", 601), ("1 h", 3601),
         ("12 h", 43201), ("24 h", 86401), ("7 d", 604801)]


HTTPS_ONLY = {"aws-jwt-verify (JwtVerifier)"}


def run_library(name, cmd, op, k1, k2, rogue):
    env = dict(os.environ, JWKS_URL=op.issuer + "/jwks", ISSUER=op.issuer, AUD=AUD)
    if name in HTTPS_ONLY:
        env["JWKS_URL"] = op.tls_base + "/jwks"
        env["NODE_EXTRA_CA_CERTS"] = op.cert_path
    env.pop("HTTP_PROXY", None); env.pop("http_proxy", None)
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
    out = {"library": name}

    def fresh(cache_control, keys):
        op.reset(keys, cache_control)
        return Driver(cmd, env)

    # A: short max-age, real time.
    d = fresh("max-age=2", [k1])
    out["version"] = d.info.get("version")
    out["fake_clock"] = d.info.get("fake", False)
    r1 = d.verify(op.token(k1))
    f1 = op.count()
    time.sleep(3.0)
    r2 = d.verify(op.token(k1))
    out["A_short_max_age"] = {"accepted": [r1["ok"], r2["ok"]], "fetches": [f1, op.count()],
                              "refetched_after_3s": op.count() > f1,
                              "errors": [r.get("error") for r in (r1, r2) if not r["ok"]]}
    d.close()

    # B and C: stepped fake clock.
    for label, cc in (("B_long_max_age", "max-age=604800"), ("C_no_header", None)):
        d = fresh(cc, [k1])
        if not out["fake_clock"]:
            out[label] = "needs a fake clock; see source notes"
            d.close()
            continue
        r = d.verify(op.token(k1))
        base = op.count()
        first = None
        elapsed = 0
        trace = []
        for step_label, at in STEPS:
            d.advance(at - elapsed)
            elapsed = at
            d.verify(op.token(k1))
            time.sleep(0.05)  # let caches that reuse a clock reading for a moment catch up
            rv = d.verify(op.token(k1))
            trace.append((step_label, op.count(), rv["ok"]))
            if first is None and op.count() > base:
                first = step_label
        out[label] = {"warm_ok": r["ok"], "first_refetch_at_or_before": first or "never (within 7 d)",
                      "trace": trace}
        d.close()

    # F: the T2 check. Two keys published and cached, k1 withdrawn, clock 24 h + 1 s on.
    d = fresh(None, [k1, k2])
    if not out["fake_clock"]:
        out["F_withdrawn_key_after_24h"] = "needs a fake clock; see source notes"
        d.close()
    else:
        rw = d.verify(op.token(k1))
        rw2 = d.verify(op.token(k2))
        op.keys = [k2]
        d.advance(86401)
        d.verify(op.token(k2))  # give a cache that reuses a clock reading a moment to catch up
        time.sleep(0.05)
        rk1 = d.verify(op.token(k1))
        rk2 = d.verify(op.token(k2))
        out["F_withdrawn_key_after_24h"] = {"warm_ok": [rw["ok"], rw2["ok"]],
                                            "withdrawn_key_still_accepted": rk1["ok"],
                                            "remaining_key_accepted": rk2["ok"]}
        d.close()

    # D and E.
    d = fresh("max-age=86400", [k1])
    rw = d.verify(op.token(k1))
    base = op.count()
    if out["fake_clock"]:
        d.advance(31)
        waited = "31 s (fake clock)"
    else:
        time.sleep(35)
        waited = "35 s (real clock)"
    op.keys.append(k2)
    rk2 = d.verify(op.token(k2))
    after_d = op.count()
    out["D_unknown_kid"] = {"warm_ok": rw["ok"], "waited": waited, "new_key_accepted": rk2["ok"],
                            "fetches_for_new_key": after_d - base, "error": rk2.get("error")}
    d.close()

    # E: a fresh instance, warmed up, then past any cooldown, then 20 forged kids in ~2 s.
    d = fresh("max-age=86400", [k1])
    d.verify(op.token(k1))
    if out["fake_clock"]:
        d.advance(31)
    else:
        time.sleep(35)
    base = op.count()
    burst_ok = 0
    for i in range(20):
        rb = d.verify(op.token(rogue, kid=f"unknown-{uuid.uuid4().hex[:8]}"))
        burst_ok += rb["ok"]
        time.sleep(0.1)
    out["E_burst"] = {"tokens": 20, "fetches": op.count() - base, "accepted": burst_ok}
    d.close()
    return out


DRIVERS = {
    "PyJWT (PyJWKClient)": [sys.executable, "drivers/pyjwt_driver.py"],
    "google-auth (id_token.verify_token)": [sys.executable, "drivers/google_auth_driver.py"],
    "jose (createRemoteJWKSet)": ["node", "drivers/jose_driver.mjs"],
    "jwks-rsa": ["node", "drivers/jwksrsa_driver.js"],
    "aws-jwt-verify (JwtVerifier)": ["node", "drivers/awsjwtverify_driver.js"],
    "cryptojwt (KeyJar)": [sys.executable, "drivers/cryptojwt_driver.py"],
}


def main(names):
    op = MockOP()
    k1, k2, rogue = Key("k1"), Key("k2"), Key("rogue")
    results = []
    try:
        for name in names:
            print(f"--- {name}", flush=True)
            try:
                res = run_library(name, DRIVERS[name], op, k1, k2, rogue)
            except Exception as e:  # noqa: BLE001
                res = {"library": name, "error": f"{type(e).__name__}: {e}"}
            print(json.dumps(res, indent=1), flush=True)
            results.append(res)
    finally:
        op.stop()
    return results


if __name__ == "__main__":
    names = sys.argv[1:] or list(DRIVERS)
    res = main(names)
    path = os.path.join(HERE, "results", "results-" + "_".join(n.split()[0] for n in names)[:60] + ".json")
    with open(path, "w") as f:
        json.dump(res, f, indent=1)
    print("saved", path)
