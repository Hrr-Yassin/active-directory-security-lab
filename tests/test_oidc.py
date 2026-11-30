from base64 import b64encode, urlsafe_b64encode
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import jwt

from adie.api import create_app
from adie.settings import Settings
from adie.storage import Binding


def test_oidc_code_pkce_signed_identity_replay_and_project_roles(tmp_path):
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signing.public_key())) | {"kid": "fixture", "alg": "RS256"}
    exchange = {}

    class IdentityProvider(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def send_json(self, status, body):
            content = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self):
            self.send_json(200, {"keys": [public]}) if self.path == "/keys" else self.send_json(404, {})

        def do_POST(self):
            fields = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            verifier = fields["code_verifier"][0]
            challenge = urlsafe_b64encode(sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            if (
                self.path != "/token" or fields["code"] != ["fictional-issued-code"] or challenge != exchange["code_challenge"]
                or fields["redirect_uri"] != [exchange["redirect_uri"]] or self.headers.get("Authorization") != exchange["client_auth"]
            ):
                self.send_json(400, {"error": "invalid_grant"})
                return
            now = int(time.time())
            claims = {"iss": issuer, "sub": "fixture-subject", "aud": "adie-local", "iat": now,
                      "exp": now + 120, "nonce": exchange["nonce"]}
            claims.update(exchange.get("claim_override", {}))
            self.send_json(200, {"id_token": jwt.encode(claims, signing, algorithm="RS256", headers={"kid": "fixture"})})

    provider = ThreadingHTTPServer(("127.0.0.1", 0), IdentityProvider)
    service = threading.Thread(target=provider.serve_forever, daemon=True)
    service.start()
    issuer = f"http://127.0.0.1:{provider.server_port}"
    origin = "http://127.0.0.1:5173"
    secret = "fictional-idp-client-secret"
    exchange["client_auth"] = "Basic " + b64encode(f"adie-local:{secret}".encode()).decode()
    root = tmp_path / "application"
    app = create_app(Settings(root=root, origin=origin, oidc=[{
        "organization": "fictional", "issuer": issuer, "authorization_endpoint": issuer + "/authorize",
        "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "client_id": "adie-local",
        "credential_ref": "provider", "accounts": [{"subject": "fixture-subject", "username": "reviewer"}],
    }]), enable_worker=False)
    (root / "secrets").mkdir(mode=0o700)
    (root / "secrets/provider").write_text(secret)
    (root / "secrets/provider").chmod(0o600)
    app.state.store.set_user(Binding("fictional", "approved"), "reviewer", "fictional-local-password", "approver")
    try:
        with TestClient(app, base_url=origin, headers={"Origin": origin}) as client:
            assert client.post("/api/v1/auth/oidc/start", json={"organization": "fictional"},
                               headers={"Origin": "https://outside.example"}).status_code == 403

            def handshake():
                result = client.post("/api/v1/auth/oidc/start", json={"organization": "fictional"})
                assert result.status_code == 200 and "SameSite=lax" in result.headers["Set-Cookie"]
                grant = parse_qs(urlsplit(result.json()["authorization_url"]).query)
                assert grant["code_challenge_method"] == ["S256"]
                exchange.update({key: value[0] for key, value in grant.items()})
                return {"state": exchange["state"], "code": "fictional-issued-code"}

            arguments = handshake()
            with TestClient(app, base_url=origin) as stranger:
                assert stranger.get("/api/v1/auth/oidc/callback", params=arguments).status_code == 401
            accepted = client.get("/api/v1/auth/oidc/callback", params=arguments, follow_redirects=False)
            assert accepted.status_code == 303 and "SameSite=strict" in accepted.headers["Set-Cookie"]
            assert client.get("/api/v1/session").json()["projects"] == {"approved": "approver"}
            assert client.get("/api/v1/projects/restricted/workspace").status_code == 404
            assert client.get("/api/v1/auth/oidc/callback", params=arguments, follow_redirects=False).status_code == 401
            assert client.post("/api/v1/auth/logout").status_code == 200
            for bad_claims in ({"nonce": "unrelated"}, {"aud": "different-client"}, {"sub": "unmapped"}):
                exchange["claim_override"] = bad_claims
                denied = client.get("/api/v1/auth/oidc/callback", params=handshake(), follow_redirects=False)
                assert denied.status_code == 401 and client.get("/api/v1/session").status_code == 401
    finally:
        provider.shutdown()
        provider.server_close()
        service.join(timeout=2)
