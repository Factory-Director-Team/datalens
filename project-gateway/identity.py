"""Keycloak authorization code + PKCE, with server-side access tokens only."""

import asyncio
import base64
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode

import jwt
from starlette.exceptions import HTTPException


@dataclass
class Login:
    subject: str
    token: str = field(repr=False)
    renew: str | None = field(repr=False)
    expires: float
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    @classmethod
    def from_tokens(cls, subject, tokens):
        return cls(
            subject,
            tokens["access_token"],
            tokens.get("refresh_token"),
            time.monotonic() + int(tokens.get("expires_in", 300)),
        )


@dataclass(frozen=True)
class Challenge:
    nonce: str
    verifier: str
    browser: str


class Keycloak:
    def __init__(self, config, secret, http):
        self.base = config.issuer + "/protocol/openid-connect"
        self.cfg = config
        self.secret = secret
        self.http = http
        self.callback = config.origin + "/_bi/callback"

    def authorize(self, state, challenge):
        digest = hashlib.sha256(challenge.verifier.encode()).digest()
        return (
            self.base
            + "/auth?"
            + urlencode(
                {
                    "response_type": "code",
                    "client_id": self.cfg.client,
                    "redirect_uri": self.callback,
                    "scope": "openid profile",
                    "state": state,
                    "nonce": challenge.nonce,
                    "code_challenge_method": "S256",
                    "code_challenge": base64.urlsafe_b64encode(digest)
                    .decode()
                    .rstrip("="),
                }
            )
        )

    async def exchange(self, challenge, code):
        response = await self.http.post(
            self.base + "/token",
            auth=(self.cfg.client, self.secret),
            headers={"Cookie": ""},
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.callback,
                "code_verifier": challenge.verifier,
            },
        )
        if response.status_code != 200:
            raise HTTPException(401)
        tokens = response.json()
        keys = await self.http.get(self.base + "/certs", headers={"Cookie": ""})
        keys.raise_for_status()
        raw = tokens["id_token"]
        kid = jwt.get_unverified_header(raw).get("kid")
        matches = [
            k
            for k in keys.json()["keys"]
            if kid
            and k.get("kid") == kid
            and k.get("use", "sig") == "sig"
            and k.get("kty") == "RSA"
        ]
        if len(matches) != 1:
            raise HTTPException(401)
        claims = jwt.decode(
            raw,
            jwt.PyJWK.from_dict(matches[0]).key,
            issuer=self.cfg.issuer,
            audience=self.cfg.client,
            algorithms=["RS256"],
            options={"require": ["exp", "iat", "iss", "aud", "nonce", "sub"]},
        )
        if (
            claims.get("azp", self.cfg.client) != self.cfg.client
            or not claims["sub"]
            or not secrets.compare_digest(challenge.nonce, claims["nonce"])
        ):
            raise HTTPException(401)
        return Login.from_tokens(claims["sub"], tokens)

    async def current(self, login):
        # Keycloak may rotate the refresh token. Only one request renews a session.
        async with login.lock:
            if login.renew and time.monotonic() + 15 >= login.expires:
                refreshed = await self.http.post(
                    self.base + "/token",
                    auth=(self.cfg.client, self.secret),
                    headers={"Cookie": ""},
                    data={"grant_type": "refresh_token", "refresh_token": login.renew},
                )
                if refreshed.status_code != 200:
                    raise HTTPException(401)
                updated = Login.from_tokens(login.subject, refreshed.json())
                login.token = updated.token
                login.expires = updated.expires
                login.renew = updated.renew or login.renew
        result = await self.http.get(
            self.base + "/userinfo",
            headers={"Authorization": "Bearer " + login.token, "Cookie": ""},
        )
        if result.status_code != 200:
            raise HTTPException(401)
        info = result.json()
        if info.get("sub") != login.subject:
            raise HTTPException(401)
        return info
