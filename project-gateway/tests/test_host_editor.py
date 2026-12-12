"""Role changes, browser contexts and scope splitting for application-managed SSO."""

import json
import secrets
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import ValidationError
from starlette.testclient import TestClient

from gateway import create_app
from policy import Config

HOST = "https://portal.example.test"
BI = HOST + ":7129"
START = HOST + "/admin/hr/bi/editor/"
TENANT = "hr-" + "a" * 16
ROOT = "a" * 13
OPEN = "/_bi/open/hr"
EDITOR = "/_bi/editor/hr"
EMBED = "/_bi/embed/hr"


def config():
    reports = {
        slug: {
            "profile": c * 64,
            "tenant": "hr-" + c * 16,
            "workbook": w * 13,
            "entries": [c * 13],
        }
        for slug, c, w in [("team", "a", "x"), ("dept", "b", "y")]
    }
    return {
        "origin": BI,
        "issuer": "https://sso.example.test/application/o/portal",
        "client": "portal",
        "projects": {
            "hr": {
                "title": "HR",
                "origin": HOST,
                "verify": HOST + "/verify/",
                "reports": reports,
            }
        },
        "host_editor": {"project": "hr", "path": "/admin/hr/bi/editor/"},
    }


@pytest.fixture
def scenario():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    secret = secrets.token_urlsafe(32)
    state = {
        "editor": secrets.token_urlsafe(32),
        "frame": secrets.token_urlsafe(32),
        "claims": [],
        "active": True,
        "subject": "subject-1",
        "report": "team",
        "purpose": "editor",
    }

    def remote(req):
        if req.url.host == "ui":
            claims = jwt.decode(
                req.headers["x-dl-project-token"],
                key.public_key(),
                algorithms=["PS256"],
            )
            state["claims"].append(claims)
            return httpx.Response(200, content="ok")
        assert str(req.url) == HOST + "/verify/"
        assert req.headers["authorization"] == "Bearer " + secret
        assert not req.headers.get("cookie")
        data = json.loads(req.content)
        action = data["action"]
        editor = action.startswith("editor_")
        prefix = "editor" if editor else "frame"
        exchange = action.endswith("exchange")
        expected = prefix if exchange else prefix + "_grant"
        if not state["active"] or data["token"] != state.get(expected):
            return httpx.Response(403)
        if exchange:
            del state[expected]
            state[prefix + "_grant"] = secrets.token_urlsafe(32)
        report = state["report"]
        payload = {
            "sub": state["subject"],
            "project": "hr",
            "profile": ("a" if report == "team" else "b") * 64,
            "report": report,
        }
        if editor:
            payload["purpose"] = state["purpose"]
        if exchange:
            payload["grant"] = state[prefix + "_grant"]
        return httpx.Response(200, json=payload)

    app = create_app(
        Config.model_validate(config()),
        key,
        None,
        {"hr": secret},
        httpx.AsyncClient(transport=httpx.MockTransport(remote)),
    )
    with TestClient(app, base_url=BI, follow_redirects=False) as client:
        yield client, state


def exchange(c, endpoint, code, origin=HOST):
    return c.post(endpoint, json={"code": code}, headers={"origin": origin})


def test_separate_host_grants_in_same_browser(scenario):
    c, s = scenario
    assert c.get(OPEN).headers["location"] == START
    assert c.get("/").headers["location"] == START
    assert c.get(OPEN, headers={"Sec-Fetch-Dest": "iframe"}).status_code == 403
    assert c.get("/_bi/callback?code=x&state=y").status_code == 403
    assert c.get("/_bi/open/other").status_code == 403
    assert (
        c.options(EDITOR, headers={"Origin": HOST}).headers[
            "Access-Control-Allow-Origin"
        ]
        == HOST
    )
    editor, frame = s["editor"], s["frame"]
    assert exchange(c, EDITOR, editor, "https://other.example.test").status_code == 403
    assert exchange(c, EDITOR, frame).status_code == 403
    assert exchange(c, EMBED, editor).status_code == 403
    url = exchange(c, EDITOR, editor).json()["url"]
    assert url.startswith("/?__bi=")
    assert exchange(c, EDITOR, editor).status_code == 403
    iframe = exchange(c, EMBED, frame).json()["url"]
    assert c.get(url, headers={"sec-fetch-dest": "iframe"}).status_code == 403
    assert c.get(url).status_code == 200
    assert s["claims"][-1]["roles"] == ["datalens.editor"]
    assert s["claims"][-1]["project"] == {"mode": "direct", "id": TENANT}
    assert c.get(iframe, headers={"sec-fetch-dest": "iframe"}).status_code == 200
    assert s["claims"][-1]["roles"] == ["datalens.viewer"]
    assert s["claims"][-1]["project"]["id"] == TENANT
    assert s["claims"][-1]["project"]["entryIds"] == [ROOT]
    assert c.get(url).status_code == 200
    assert "HR" in c.get("/_bi/projects").text
    assert "Редактор" in c.get("/_bi/projects").text
    assert c.get("/_bi/open/" + TENANT).status_code == 403
    assert c.get(OPEN).headers["location"].startswith("/?__bi=")
    assert c.post("/_bi/logout", headers={"origin": BI}).status_code == 200
    assert c.get(url).status_code in {401, 403}
    assert c.get(iframe, headers={"sec-fetch-dest": "iframe"}).status_code == 200


def test_recheck_on_request(scenario):
    c, s = scenario
    url = exchange(c, EDITOR, s["editor"]).json()["url"]
    ctx = parse_qs(urlsplit(url).query)["__bi"][0]
    headers = {"origin": BI, "x-bi-context": ctx}
    assert c.post("/gateway/root/us/createWorkbook", headers=headers).status_code == 200
    for name, value in [
        ("report", "dept"),
        ("subject", "other"),
        ("purpose", "viewer"),
        ("active", False),
    ]:
        previous = s[name]
        s[name] = value
        assert (
            c.post("/gateway/root/us/createWorkbook", headers=headers).status_code
            == 403
        )
        s[name] = previous
    assert len(s["claims"]) == 1


def test_host_grant_wrong_purpose_and_tenant(scenario):
    c, s = scenario
    s["purpose"] = "viewer"
    assert exchange(c, EDITOR, s["editor"]).status_code == 403
    s["editor"] = secrets.token_urlsafe(32)
    s["purpose"] = "editor"
    s["report"] = "dept"
    result = exchange(c, EDITOR, s["editor"])
    assert c.get(result.json()["url"]).status_code == 200
    assert s["claims"][-1]["project"] == {"id": "hr-" + "b" * 16, "mode": "direct"}


def test_nonisolated_config_refused():
    for path in ["//evil.test", "/..", "/a/../", "/\\evil", "/launch?x=1"]:
        d = config()
        d["host_editor"]["path"] = path
        with pytest.raises(ValidationError):
            Config.model_validate(d)
    for tenant in ["hr", "common", TENANT, None]:
        d = config()
        d["projects"]["hr"]["reports"]["dept"]["tenant"] = tenant
        with pytest.raises(ValidationError):
            Config.model_validate(d)
    d = config()
    del d["host_editor"]
    with pytest.raises(ValidationError):
        Config.model_validate(d)
