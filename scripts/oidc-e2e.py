#!/usr/bin/env python3
"""Real end-to-end validation of internal/oidc's bearer-token verification
as wired into 'k8g serve' (internal/cli/serve.go), against kind-k8g-lab.

internal/oidc/verifier_test.go already covers the Verifier type's internal
logic against an in-process httptest server. This script instead drives
the whole real path once: a real local HTTP server serving a real
.well-known/openid-configuration discovery document and a real JWKS, a
real RSA key pair generated and used for RS256 signing via the system
openssl binary (no mocked crypto), and the real ./bin/k8g serve process
authenticating actual HTTP requests against it -- alongside its existing
static --token-file credential, never instead of it.
"""
import base64
import http.server
import json
import os
import pathlib
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "demo"
audience = "k8g-oidc-e2e"
cache_dir = root / ".cache/lab"
cache_dir.mkdir(parents=True, exist_ok=True)
token_path = cache_dir / "k8g-oidc-static-token-e2e.json"


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


def kubectl(*args, **kw):
    return ok(["kubectl", "--context", context, *args], **kw)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def gen_rsa_key(path: pathlib.Path):
    ok(["openssl", "genrsa", "-out", str(path), "2048"])
    pub = path.with_suffix(".pub.pem")
    ok(["openssl", "rsa", "-in", str(path), "-pubout", "-out", str(pub)])
    modulus_line = ok(["openssl", "rsa", "-pubin", "-in", str(pub), "-noout", "-modulus"]).strip()
    hexmod = modulus_line.split("=", 1)[1]
    n_bytes = bytes.fromhex(hexmod)
    text = ok(["openssl", "rsa", "-pubin", "-in", str(pub), "-text", "-noout"])
    m = re.search(r"Exponent:\s*(\d+)", text)
    assert m, text
    e_int = int(m.group(1))
    e_bytes = e_int.to_bytes((e_int.bit_length() + 7) // 8, "big")
    return n_bytes, e_bytes


def sign_rs256(key_path: pathlib.Path, signing_input: bytes) -> bytes:
    p = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key_path)], input=signing_input, capture_output=True)
    assert p.returncode == 0, p.stderr
    return p.stdout


def make_jwt(key_path, kid, issuer, aud, sub="e2e-subject", exp_delta=300):
    header = {"alg": "RS256", "kid": kid, "typ": "JWT"}
    now = int(time.time())
    claims = {"iss": issuer, "aud": aud, "sub": sub, "iat": now, "exp": now + exp_delta}
    signing_input = (b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(claims).encode())).encode()
    sig = sign_rs256(key_path, signing_input)
    return signing_input.decode() + "." + b64url(sig)


server_ok = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server_ok.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").strip() == "node/k8g-lab-control-plane"

ok(["make", "build"])

key_a = cache_dir / "k8g-oidc-e2e-key-a.pem"
key_b = cache_dir / "k8g-oidc-e2e-key-b.pem"
n_a, e_a = gen_rsa_key(key_a)
gen_rsa_key(key_b)  # a second, never-registered key, to prove signature verification is real

issuer_port = free_port()
issuer = f"http://127.0.0.1:{issuer_port}"
jwks = {"keys": [{"kty": "RSA", "kid": "e2e-key-1", "alg": "RS256", "n": b64url(n_a), "e": b64url(e_a)}]}
discovery = {"issuer": issuer, "jwks_uri": f"{issuer}/jwks.json"}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/.well-known/openid-configuration":
            body = json.dumps(discovery).encode()
        elif self.path == "/jwks.json":
            body = json.dumps(jwks).encode()
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)


httpd = http.server.HTTPServer(("127.0.0.1", issuer_port), Handler)
issuer_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
issuer_thread.start()

token_path.unlink(missing_ok=True)
ok(["./bin/k8g", "api-token", "--file", str(token_path)])
static_token = json.loads(token_path.read_text())["token"]

proc = subprocess.Popen(
    [
        "./bin/k8g", "--context", context, "-n", namespace,
        "serve",
        "--token-file", str(token_path),
        "--oidc-issuer-url", issuer,
        "--oidc-audience", audience,
        "--listen", "127.0.0.1:0",
    ],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
)
try:
    addr = None
    deadline = time.time() + 15
    while time.time() < deadline:
        line = proc.stdout.readline()
        if "Authenticated read-only API listening on" in line:
            addr = line.strip().rsplit(" ", 1)[-1]
            break
    assert addr, "serve never became ready"

    def call(bearer):
        req = urllib.request.Request(f"http://{addr}/healthz", method="GET")
        if bearer is not None:
            req.add_header("Authorization", f"Bearer {bearer}")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    status, _ = call(None)
    assert status == 401, f"no bearer token: {status}"

    status, body = call(static_token)
    assert status == 200 and body["status"] == "ready", (status, body)

    good_jwt = make_jwt(key_a, "e2e-key-1", issuer, audience)
    status, body = call(good_jwt)
    assert status == 200 and body["status"] == "ready", ("real OIDC identity token rejected", status, body)

    wrong_key_jwt = make_jwt(key_b, "e2e-key-1", issuer, audience)
    status, _ = call(wrong_key_jwt)
    assert status == 401, f"a token signed by an unregistered key must be rejected, got {status}"

    wrong_aud_jwt = make_jwt(key_a, "e2e-key-1", issuer, "someone-else")
    status, _ = call(wrong_aud_jwt)
    assert status == 401, f"wrong audience must be rejected, got {status}"

    expired_jwt = make_jwt(key_a, "e2e-key-1", issuer, audience, exp_delta=-3600)
    status, _ = call(expired_jwt)
    assert status == 401, f"expired token must be rejected, got {status}"

    unknown_kid_jwt = make_jwt(key_a, "no-such-kid", issuer, audience)
    status, _ = call(unknown_kid_jwt)
    assert status == 401, f"unknown key id must be rejected, got {status}"

    print(
        "PASS: the real ./bin/k8g serve process on kind-k8g-lab accepted "
        "its static --token-file credential, independently accepted a real "
        "RS256 JWT verified against a real local OIDC discovery document "
        "and JWKS (no mocked crypto, no in-process httptest server), and "
        "rejected a token with no bearer, a signature from a never-"
        "registered key, a wrong audience, an expired token, and an "
        "unknown key id -- all with a bare 401, matching internal/oidc's "
        "'no authenticated/not authorized distinction leaked' discipline."
    )
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    httpd.shutdown()
    token_path.unlink(missing_ok=True)
    for p in (key_a, key_a.with_suffix(".pub.pem"), key_b, key_b.with_suffix(".pub.pem")):
        p.unlink(missing_ok=True)
