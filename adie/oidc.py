"""Bounded OIDC authorization-code exchange with local account mapping."""

from base64 import urlsafe_b64encode
from hashlib import sha256
import hmac
import secrets
import time
from urllib.parse import urlencode

import httpx
import jwt

from .documents import strict_json
from .planning import digest
from .settings import OidcProvider, Settings
from .storage import Store, token_hash

FLOW_TTL = 300


def start(store: Store, provider: OidcProvider, callback: str) -> tuple[str, str]:
    state, browser, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(4))
    challenge = urlsafe_b64encode(sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    now = int(time.time())
    with store.db(write=True) as conn:
        conn.execute("DELETE FROM oidc_flow WHERE expires_at<=?", (now,))
        conn.execute("INSERT INTO oidc_flow VALUES (?,?,?,?,?,?,?)", (
            token_hash(state), token_hash(browser), provider.organization, digest(provider.model_dump(mode="json")),
            nonce, verifier, now + FLOW_TTL,
        ))
    query = urlencode({
        "response_type": "code", "client_id": provider.client_id, "scope": "openid",
        "redirect_uri": callback, "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256",
    })
    return provider.authorization_endpoint + "?" + query, browser


def consume(store: Store, state: str, browser: str) -> dict:
    if len(state) != 43 or len(browser) != 43:
        raise ValueError("Invalid sign-in context")
    with store.db(write=True) as conn:
        row = conn.execute("""
            DELETE FROM oidc_flow WHERE state_hash=? AND browser_hash=? AND expires_at>? RETURNING *
        """, (token_hash(state), token_hash(browser), int(time.time()))).fetchone()
    if not row:
        raise ValueError("Stale sign-in context")
    return dict(row)


def json_response(client, method: str, url: str, **options):
    with client.stream(method, url, **options) as response:
        response.raise_for_status()
        content = bytearray()
        for chunk in response.iter_bytes():
            content.extend(chunk)
            if len(content) > 250_000:
                raise ValueError("Identity response exceeds size limit")
        return strict_json(content.decode())


def identity(settings: Settings, provider: OidcProvider, flow: dict, code: str, callback: str) -> str:
    if flow["provider_digest"] != digest(provider.model_dump(mode="json")):
        raise ValueError("Identity provider enrollment changed")
    with httpx.Client(timeout=8, follow_redirects=False, trust_env=False) as client:
        response = json_response(client, "POST", provider.token_endpoint,
                                 auth=(provider.client_id, settings.secret(provider.credential_ref)), data={
                                     "grant_type": "authorization_code", "code": code, "code_verifier": flow["verifier"],
                                     "redirect_uri": callback,
                                 })
        token = response["id_token"]
        if not isinstance(token, str) or len(token) > 16_000:
            raise ValueError("Invalid signed identity token")
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise ValueError("Unsupported signing key")
        keys = json_response(client, "GET", provider.jwks_uri)["keys"]
    match = [key for key in keys if isinstance(key, dict) and key.get("kid") == header["kid"]
             and key.get("kty") == "RSA" and key.get("use", "sig") == "sig" and key.get("alg", "RS256") == "RS256"]
    if len(match) != 1:
        raise ValueError("Identity provider signing key is unavailable")
    key = jwt.PyJWK.from_dict(match[0], algorithm="RS256")
    if key.key.key_size < 2048:
        raise ValueError("Identity provider signing key is below the supported strength")
    claims = jwt.decode(token, key, algorithms=["RS256"], issuer=provider.issuer, audience=provider.client_id,
                        options={"require": ["iss", "sub", "aud", "iat", "exp", "nonce"]}, leeway=20)
    presented = claims["nonce"]
    audience, authorized_party = claims["aud"], claims.get("azp")
    if not isinstance(presented, str) or not hmac.compare_digest(presented.encode(), flow["nonce"].encode()):
        raise ValueError("Identity provider nonce does not match this browser flow")
    if (authorized_party is not None or isinstance(audience, list) and len(audience) > 1) and authorized_party != provider.client_id:
        raise ValueError("Identity token has a different authorized party")
    subject = next((row for row in provider.accounts if row.subject == claims["sub"]), None)
    if subject is None:
        raise ValueError("Identity is not enrolled in the organization")
    return subject.username.casefold()
