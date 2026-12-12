"""One real ASGI app. Only the network to Keycloak, HR and upstream UI is replaced."""

import json
import secrets
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from gateway import create_app
from policy import Config, memberships

BI = "https://dashboards.example.test"
HR = "https://hr.example.test"
ISSUER = "https://sso.example.test/realms/example"
ROOT = "abcdefghijklm"
CHART = "123456789abcd"
BOOK = "bcdefghijklmn"
PROFILE = "1" * 64
CONFIG = Config.model_validate(
    {
        "origin": BI,
        "issuer": ISSUER,
        "client": "datalens",
        "projects": {
            "hr": {
                "title": "HR",
                "origin": HR,
                "verify": HR + "/api/v1/bi/verify-launch/",
                "reports": {
                    "staff": {
                        "profile": PROFILE,
                        "workbook": BOOK,
                        "entries": [ROOT, CHART],
                    }
                },
            },
            "sales": {"title": "Sales"},
            "hidden": {"title": "Hidden"},
        },
    }
)


@pytest.fixture
def env():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    idp = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_key = secrets.token_urlsafe(32)
    state = SimpleNamespace(
        roles=["bi:hr:viewer", "bi:sales:editor"],
        active=True,
        requests=[],
        profile=PROFILE,
        hr_code=secrets.token_urlsafe(32),
        grant=secrets.token_urlsafe(32),
        consumed=False,
        sub="person-1",
    )

    def upstream(req):
        path = req.url.path
        if req.url.host == "ui":
            if path in {"/build/main.js", "/favicon.ico", "/os-favicon.ico"}:
                assert "x-dl-project-token" not in req.headers
                return httpx.Response(200, content="static")
            assert not req.headers.get("cookie")
            assert not req.headers.get("authorization")
            assert "x-dl-tenant-id" not in req.headers
            assert "__bi" not in req.url.params
            claims = jwt.decode(
                req.headers["x-dl-project-token"],
                key.public_key(),
                algorithms=["PS256"],
            )
            assert req.headers["x-dl-project-context"] == claims["sessionId"]
            state.requests.append(claims)
            if hasattr(state, "render"):
                return state.render(req, claims)
            if path == "/redirect":
                return httpx.Response(302, headers={"location": "/collections?x=1"})
            return httpx.Response(200, content="data", headers={"set-cookie": "bad=1"})
        if req.url.host == "hr.example.test":
            assert req.headers["authorization"] == "Bearer " + server_key
            data = json.loads(req.content)
            if (
                data["action"] == "exchange"
                and data["token"] == state.hr_code
                and not state.consumed
            ):
                state.consumed = True
            elif not (
                data["action"] == "check"
                and data["token"] == state.grant
                and state.active
            ):
                return httpx.Response(403)
            return httpx.Response(
                200,
                json={
                    "sub": state.sub,
                    "profile": state.profile,
                    "report": "staff",
                    "project": "hr",
                    "grant": state.grant,
                },
            )
        assert req.url.host == "sso.example.test"
        if path.endswith("/token"):
            if b"grant_type=refresh_token" in req.content:
                assert b"refresh_token=renew" in req.content
                state.renewals = getattr(state, "renewals", 0) + 1
                return httpx.Response(
                    200,
                    json={
                        "access_token": "access",
                        "refresh_token": "rotated",
                        "expires_in": 300,
                    },
                )
            now = int(time.time())
            claims = {
                "sub": "person-1",
                "iss": ISSUER,
                "aud": "datalens",
                "iat": now,
                "exp": now + 300,
                "nonce": state.nonce,
            }
            return httpx.Response(
                200,
                json={
                    "access_token": "access",
                    "refresh_token": "renew",
                    "expires_in": getattr(state, "ttl", 300),
                    "id_token": jwt.encode(
                        claims, idp, algorithm="RS256", headers={"kid": "one"}
                    ),
                },
            )
        if path.endswith("/certs"):
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(idp.public_key()))
            return httpx.Response(200, json={"keys": [dict(jwk, kid="one")]})
        assert (
            path.endswith("/userinfo")
            and req.headers["authorization"] == "Bearer access"
        )
        return httpx.Response(200, json={"sub": "person-1", "bi_roles": state.roles})

    app = create_app(
        CONFIG,
        key,
        "test-only",
        {"hr": server_key},
        httpx.AsyncClient(transport=httpx.MockTransport(upstream)),
    )
    state.app = app
    with TestClient(app, base_url=BI, follow_redirects=False) as client:
        state.client = client
        yield state


def login(env):
    client = env.client
    start = client.get("/")
    assert start.status_code == 303
    args = parse_qs(urlsplit(start.headers["location"]).query)
    assert args["code_challenge_method"] == ["S256"]
    env.nonce = args["nonce"][0]
    callback = "/_bi/callback?code=login&state=" + args["state"][0]
    assert client.get(callback).status_code == 303
    assert client.get(callback).status_code == 403


def begin(env):
    reply = env.client.post(
        "/_bi/embed/hr", json={"code": env.hr_code}, headers={"origin": HR}
    )
    assert reply.status_code == 200
    assert env.hr_code not in reply.text and env.grant not in reply.text
    return reply.json()["url"]


def test_separate_interactive_and_embedded_contexts(env):
    login(env)
    client = env.client
    catalog = client.get("/_bi/projects").text
    assert "HR" in catalog and "Sales" in catalog and "Hidden" not in catalog
    assert client.get("/_bi/open/hidden").status_code == 403
    sales = client.get("/_bi/open/sales").headers["location"]
    hr = client.get("/_bi/open/hr").headers["location"]
    frame = begin(env)
    assert client.get(frame, headers={"sec-fetch-dest": "iframe"}).status_code == 200
    assert env.requests[-1]["project"] == {
        "id": "hr",
        "mode": "embed",
        "entryIds": [ROOT, CHART],
        "workbookId": BOOK,
    }
    assert env.requests[-1]["roles"] == ["datalens.viewer"]
    for url, project, role in [
        (sales, "sales", "editor"),
        (hr, "hr", "viewer"),
        (sales, "sales", "editor"),
    ]:
        result = client.get(url)
        assert result.status_code == 200
        assert env.requests[-1]["project"] == {"mode": "direct", "id": project}
        assert env.requests[-1]["roles"] == ["datalens." + role]
        assert "bad" not in client.cookies
    assert len({c["userId"] for c in env.requests}) == 1
    assert client.get(hr, headers={"sec-fetch-dest": "iframe"}).status_code == 403
    assert (
        client.get("/_bi/projects", headers={"sec-fetch-dest": "iframe"}).status_code
        == 403
    )
    assert client.get(frame, headers={"sec-fetch-dest": "document"}).status_code == 403
    ctx = frame.split("__bi=")[1]
    result = client.post(
        "/api/run",
        headers={
            "origin": BI,
            "x-bi-context": ctx,
            "authorization": "Bearer other",
            "x-dl-tenant-id": "sales",
            "x-dl-project-token": "other",
        },
    )
    assert result.status_code == 200 and env.requests[-1]["project"]["mode"] == "embed"
    assert result.headers["content-security-policy"] == "frame-ancestors " + HR
    assert (
        client.get(
            frame.replace(ROOT, CHART), headers={"sec-fetch-dest": "iframe"}
        ).status_code
        == 403
    )
    assert client.get(sales, headers={"x-bi-context": ctx}).status_code == 400
    assert client.get("/api/run").status_code == 403
    assert client.get("/build/main.js").status_code == 200
    assert (
        client.get("/redirect" + sales[1:]).headers["location"]
        == "/collections?x=1&" + sales[2:]
    )
    env.roles = []
    assert client.get(sales).status_code == 403
    assert client.post("/_bi/logout", headers={"origin": BI}).status_code == 200
    assert client.get(hr).status_code == 403


def test_admin_is_still_only_a_viewer_in_hr(env):
    env.roles = ["bi:admin"]
    login(env)
    assert "Hidden" in env.client.get("/_bi/projects").text
    frame = begin(env)
    assert (
        env.client.get(frame, headers={"sec-fetch-dest": "iframe"}).status_code == 200
    )
    assert env.requests[-1]["roles"] == ["datalens.viewer"]
    assert env.requests[-1]["project"]["id"] == "hr"
    with TestClient(env.app, base_url=BI) as other:
        assert other.get(frame, headers={"sec-fetch-dest": "iframe"}).status_code == 403


def test_fail_closed_and_revocation(env):
    c = env.client
    path = "/_bi/embed/hr"
    assert (
        c.options(path, headers={"origin": HR}).headers["access-control-allow-origin"]
        == HR
    )
    assert (
        c.post(path, json={"code": env.hr_code}, headers={"origin": BI}).status_code
        == 403
    )
    assert (
        c.post(
            path, json={"code": env.hr_code, "project": "sales"}, headers={"origin": HR}
        ).status_code
        == 400
    )
    assert (
        c.post(
            "/_bi/embed/sales", json={"code": env.hr_code}, headers={"origin": HR}
        ).status_code
        == 403
    )
    frame = begin(env)
    assert (
        c.post(path, json={"code": env.hr_code}, headers={"origin": HR}).status_code
        == 403
    )
    for field, value in [("profile", "0" * 64), ("sub", "someone"), ("active", False)]:
        previous = getattr(env, field)
        setattr(env, field, value)
        assert c.get(frame, headers={"sec-fetch-dest": "iframe"}).status_code == 403
        setattr(env, field, previous)
    assert env.requests == []


def test_invalid_defaults():
    assert not memberships(CONFIG, {"bi_roles": "bi:admin"})
    assert not memberships(CONFIG, {"bi_roles": ["datalens.admin", "bi:other:editor"]})
    data = CONFIG.model_dump()
    data["projects"]["common"] = {"title": "Common"}
    with pytest.raises(ValueError):
        Config.model_validate(data)


def test_refresh_rotates_without_switching_projects(env):
    env.ttl = 2
    login(env)
    assert env.client.get("/_bi/projects").status_code == 200
    assert env.client.get("/_bi/open/sales").status_code == 303
    assert env.renewals == 1
    assert (
        env.client.get("/_bi/projects", headers={"sec-fetch-dest": "empty"}).status_code
        == 403
    )
