"""Local answers for the services this installation uses outside itself.

/sso is the company's sign-in (OpenID Connect), hooks.example.com takes the calls of automations, /jev answers short
questions about a task, /agent-runner stands in for the agent service. Everything is kept in memory; GET /_calls shows
what arrived. Not for production use.
"""
import base64, hashlib, json, os, random, secrets, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PUBLIC = os.environ.get("PUBLIC_BASE", "http://localhost:20402")
ISSUER = "http://outside/sso"
CALLS, CODES, LOCK = [], {}, threading.Lock()


def prime(bits):
    while True:
        n = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if any(n % p == 0 for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)) or (n - 1) % 65537 == 0:
            continue
        d, s = n - 1, 0
        while d % 2 == 0:
            d, s = d // 2, s + 1
        for _ in range(12):
            x = pow(secrets.randbelow(n - 3) + 2, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(s - 1):
                x = x * x % n
                if x == n - 1:
                    break
            else:
                break
        else:
            return n


P, Q = prime(1024), prime(1024)
N, D = P * Q, pow(65537, -1, (P - 1) * (Q - 1))
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
num = lambda n: b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def jwt(claims):
    head = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "k1"}).encode()) + "." + b64(json.dumps(claims).encode())
    t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(head.encode()).digest()
    em = b"\x00\x01" + b"\xff" * (256 - 3 - len(t)) + b"\x00" + t
    return head + "." + b64(pow(int.from_bytes(em, "big"), D, N).to_bytes(256, "big"))


def answers(body):
    """One answer per question, the same one for the same question."""
    out = {}
    for name, q in (body.get("questions") or {}).items():
        r = random.Random(json.dumps([body.get("state"), q], sort_keys=True))
        c = q.get("criteria") or {}
        a = {"type": q.get("type"), "confidence": 0.93}
        if q.get("type") == "choice":
            keys = list(c.get("options", c) if isinstance(c, dict) else [o.get("key", o) if isinstance(o, dict) else o for o in c])
            a["choice"] = r.choice(keys) if keys else ""
            a["probabilities"] = {k: (0.93 if k == a["choice"] else 0.02) for k in keys}
        elif q.get("type") == "score":
            a["score"] = round(r.uniform(0, 3), 2)
        else:
            a["noul"] = round(r.random(), 3)
        out[name] = a
    return {"model": body.get("model") or "local", "answers": out, "usage": {"input_tokens": 200, "output_tokens": 12}}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def out(self, code, obj, headers=()):
        b = json.dumps(obj).encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def handle_any(self):
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        host = (self.headers.get("Host") or "").split(":")[0]
        p = u.path
        if p == "/health":
            return self.out(200, {"ok": True})
        if p == "/_calls":
            return self.out(200, CALLS[-int(q.get("n", 100)):])
        with LOCK:
            CALLS.append({"at": time.time(), "host": host, "method": self.command, "path": self.path[:300], "body": raw[:600].decode("utf-8", "replace")})
            del CALLS[:-3000]
        try:
            js = json.loads(raw) if raw[:1] == b"{" else {}
        except ValueError:
            js = {}
        if p == "/sso/.well-known/openid-configuration":
            return self.out(200, {"issuer": ISSUER, "authorization_endpoint": PUBLIC + "/sso/authorize", "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/jwks", "userinfo_endpoint": ISSUER + "/userinfo",
                                  "response_types_supported": ["code"], "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"], "scopes_supported": ["openid", "email", "profile", "groups"]})
        if p == "/sso/jwks":
            return self.out(200, {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1", "n": num(N), "e": "AQAB"}]})
        if p == "/sso/authorize":  # the account is picked by the browser: &account=mail&name=...
            code = secrets.token_urlsafe(16)
            CODES[code] = {**q, "at": time.time()}
            return self.out(302, {}, [("Location", q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q.get("state", "")}))])
        if p == "/sso/token":
            f = dict(urllib.parse.parse_qsl(raw.decode()))
            c = CODES.pop(f.get("code"), None)
            if not c:
                return self.out(400, {"error": "invalid_grant"})
            now = int(time.time())
            mail = c.get("account", "guest@example.com")
            claims = {"iss": ISSUER, "aud": c.get("client_id"), "sub": hashlib.md5(mail.encode()).hexdigest(), "iat": now, "exp": now + 600, "nonce": c.get("nonce"), "email": mail, "email_verified": True, "name": c.get("name", mail.split("@")[0]), "preferred_username": mail.split("@")[0], "groups": ["staff"]}
            return self.out(200, {"access_token": secrets.token_urlsafe(16), "token_type": "Bearer", "expires_in": 600, "id_token": jwt({k: v for k, v in claims.items() if v is not None})})
        if "questions" in js:
            return self.out(200, answers(js))
        if host == "hooks.example.com":
            return self.out(200, {"received": True, "id": hashlib.md5(raw).hexdigest()[:12]})
        return self.out(200, {"ok": True})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = handle_any


if __name__ == "__main__":
    print("outside: listening on 80", flush=True)
    ThreadingHTTPServer(("", 80), H).serve_forever()
