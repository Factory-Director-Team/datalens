"""One private DataLens UI. No external cookies, authorization or context reach it."""

import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from html import escape
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from identity import Challenge, Keycloak
from policy import Config, memberships, resolve_publication, user_claims

LOGIN = "__Host-bi-login"
FLOW = "__Host-bi-flow"
BINDING = "__Host-bi-frame-"
UI = "http://ui:8080"
STATIC = re.compile(
    r"^/(?:build/[A-Za-z0-9_./@-]+|os-favicon\.ico|favicon\.ico|robots\.txt)$"
)


@dataclass(frozen=True)
class HostGrant:
    subject: str
    report: str
    grant: str


@dataclass(frozen=True)
class Context:
    project: str
    browser: str
    frame: HostGrant | None = None


class Expiring:
    """Single worker. Restart invalidates all grants. Browser binding is always required."""

    def __init__(self):
        self.items = {}
        self.next_cleanup = 0

    def add(self, value, ttl):
        now = time.monotonic()
        if now >= self.next_cleanup:
            self.items = {k: v for k, v in self.items.items() if v[0] > now}
            self.next_cleanup = now + 15
        if len(self.items) >= 20000:
            raise HTTPException(503)
        key = secrets.token_hex(16)
        self.items[key] = (now + ttl, value)
        return key

    def get(self, key, pop=False):
        if not key:
            return None
        record = self.items.pop(key, None) if pop else self.items.get(key)
        if record and record[0] > time.monotonic():
            return record[1]
        return None


def cookie(response, name, value, ttl, samesite="strict"):
    response.set_cookie(
        name,
        value,
        secure=True,
        httponly=True,
        samesite=samesite,
        max_age=ttl,
        path="/",
    )


def page(body):
    return HTMLResponse(
        """<!doctype html><html lang="ru"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Проекты · DataLens</title>
    <style>body{margin:8vh auto;padding:0 24px;max-width:680px;background:#f6f8fa;color:#192838;
    font:16px/1.5 system-ui}a{display:flex;align-items:center;justify-content:space-between;
    padding:18px 22px;background:white;border:1px solid #dfe5ec;color:#125b76;border-radius:12px;
    text-decoration:none;font-weight:600;margin:12px 0}a:hover{border-color:#125b76}
    small{font-weight:400;color:#47586b}button{background:none;color:#40566c;cursor:pointer;
    border:0;font:inherit;padding:12px 0}</style><main>"""
        + body
        + '<form action="/_bi/logout" method="post"><button>Выйти из BI</button></form></main></html>',
        headers={
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        },
    )


def create_app(config, signer, client_secret, app_keys, http=None):
    if any(
        p.reports and len(app_keys.get(slug, "")) < 32
        for slug, p in config.projects.items()
    ):
        raise ValueError("Missing application key")
    backend = http or httpx.AsyncClient(
        follow_redirects=False, trust_env=False, timeout=8
    )
    host = config.host_editor
    oidc = None if host else Keycloak(config, client_secret, backend)
    challenges, logins, contexts = Expiring(), Expiring(), Expiring()

    @asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            await backend.aclose()

    def login_redirect():
        if host:
            return RedirectResponse(
                config.projects[host.project].origin + host.path, 303
            )
        challenge = Challenge(
            secrets.token_urlsafe(24),
            secrets.token_urlsafe(48),
            secrets.token_urlsafe(24),
        )
        state = challenges.add(challenge, 300)
        response = RedirectResponse(oidc.authorize(state, challenge), 303)
        cookie(response, FLOW, challenge.browser, 300, "lax")
        return response

    async def direct(request):
        path = request.url.path
        if request.headers.get("sec-fetch-dest") not in {None, "document"}:
            raise HTTPException(403)
        slug = request.path_params.get("project")
        if host and (path == "/_bi/callback" or (slug and slug != host.project)):
            raise HTTPException(403)
        if path == "/_bi/callback":
            challenge = challenges.get(request.query_params.get("state"), pop=True)
            if (
                not challenge
                or request.cookies.get(FLOW) != challenge.browser
                or not request.query_params.get("code")
            ):
                raise HTTPException(403)
            user = await oidc.exchange(challenge, request.query_params["code"])
            response = RedirectResponse("/_bi/projects", 303)
            cookie(response, LOGIN, logins.add(user, 1800), 1800)
            cookie(response, FLOW, "", 0)
            return response
        browser = request.cookies.get(LOGIN)
        if path == "/_bi/logout":
            if request.method == "GET":
                return page("<h1>Завершить сеанс BI?</h1>")
            if request.headers.get("origin") != config.origin:
                raise HTTPException(403)
            logins.get(browser, pop=True)
            response = HTMLResponse('<a href="/_bi/projects">Открыть BI</a>')
            cookie(response, LOGIN, "", 0)
            return response
        user = logins.get(browser)
        if not user:
            return login_redirect()
        try:
            if host:
                await check_host_grant(host.project, user, editor=True)
                roles = {host.project: "editor"}
                if path == "/":
                    slug = host.project
            else:
                roles = memberships(config, await oidc.current(user))
        except HTTPException as error:
            if error.status_code != 401 and not (host and error.status_code == 403):
                raise
            logins.get(browser, pop=True)
            return login_redirect()
        if slug:
            if slug not in roles:
                raise HTTPException(403)
            context = contexts.add(Context(slug, browser), 1800)
            return RedirectResponse("/?__bi=" + context, 303)
        labels = {"admin": "Администратор", "editor": "Редактор", "viewer": "Просмотр"}
        links = "".join(
            f'<a href="/_bi/open/{k}">{escape(config.projects[k].title)}<small>{labels[v]}</small></a>'
            for k, v in roles.items()
        )
        return page(
            "<small>DATALENS</small><h1>Мои проекты</h1>"
            + (links or "<p>Нет доступных проектов.</p>")
        )

    async def application(slug, action, token):
        reply = await backend.post(
            config.projects[slug].verify,
            headers={"Authorization": "Bearer " + app_keys[slug], "Cookie": ""},
            json={"action": action, "token": token},
            timeout=5,
        )
        if reply.status_code != 200:
            raise HTTPException(403 if reply.status_code in {401, 403} else 503)
        data = reply.json()
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("sub"), str)
            or not data["sub"]
            or len(data["sub"]) > 255
        ):
            raise HTTPException(403)
        expected = "editor" if action.startswith("editor_") else "viewer"
        if data.get("purpose", "viewer") != expected:
            raise HTTPException(403)
        scope = resolve_publication(config, slug, data)
        if not scope:
            raise HTTPException(403)
        return scope, data

    async def check_host_grant(slug, proof, *, editor):
        scope, data = await application(
            slug, "editor_check" if editor else "check", proof.grant
        )
        if data["sub"] != proof.subject or data["report"] != proof.report:
            raise HTTPException(403)
        return scope

    async def launch_editor(request):
        if not host or request.path_params["project"] != host.project:
            raise HTTPException(403)
        return await launch(request, editor=True)

    async def launch(request, editor=False):
        slug = request.path_params["project"]
        project = config.projects.get(slug)
        if (
            not project
            or not project.reports
            or project.origin != request.headers.get("origin")
        ):
            raise HTTPException(403)
        headers = {
            "Access-Control-Allow-Origin": project.origin,
            "Access-Control-Allow-Credentials": "true",
            "Vary": "Origin",
        }
        if request.method == "OPTIONS":
            return Response(
                status_code=204,
                headers={
                    **headers,
                    "Access-Control-Allow-Methods": "POST",
                    "Access-Control-Allow-Headers": "content-type",
                },
            )
        if int(request.headers.get("content-length", "0")) > 1024:
            raise HTTPException(413)
        if request.headers.get("content-type", "").split(";")[0] != "application/json":
            raise HTTPException(415)
        body = await request.json()
        if (
            not isinstance(body, dict)
            or set(body) != {"code"}
            or not isinstance(body["code"], str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", body["code"])
        ):
            raise HTTPException(400)
        scope, data = await application(
            slug, "editor_exchange" if editor else "exchange", body["code"]
        )
        if not isinstance(data.get("grant"), str) or not data["grant"]:
            raise HTTPException(403)
        proof = HostGrant(data["sub"], data["report"], data["grant"])
        if editor:
            # Editor grants are distinct from embeds even if the same person uses both.
            logins.get(request.cookies.get(LOGIN), pop=True)
            browser = logins.add(proof, 1800)
            ctx = contexts.add(Context(slug, browser), 1800)
            response = JSONResponse({"url": "/?__bi=" + ctx}, headers=headers)
            cookie(response, LOGIN, browser, 1800)
            return response
        browser = secrets.token_hex(24)
        ctx = contexts.add(Context(slug, browser, proof), 1800)
        url = "/" + scope["entryIds"][0] + "?_embedded=1&__bi=" + ctx
        response = JSONResponse({"url": url}, headers=headers)
        cookie(response, BINDING + ctx, browser, 1800)
        return response

    async def authorize(request, ctx):
        context = contexts.get(ctx)
        if not context:
            raise HTTPException(403)
        slug = context.project
        if context.frame:
            if request.cookies.get(BINDING + ctx) != context.browser:
                raise HTTPException(403)
            frame = context.frame
            scope = await check_host_grant(slug, frame, editor=False)
            return user_claims(
                config, frame.subject, scope, "viewer", ctx, int(time.time())
            )
        if request.cookies.get(LOGIN) != context.browser:
            raise HTTPException(403)
        user = logins.get(context.browser)
        if not user:
            raise HTTPException(401)
        if host:
            if slug != host.project:
                raise HTTPException(403)
            scope = await check_host_grant(slug, user, editor=True)
            return user_claims(
                config,
                user.subject,
                {"id": scope["id"], "mode": "direct"},
                "editor",
                ctx,
                int(time.time()),
            )
        info = await oidc.current(user)
        roles = memberships(config, info)
        if slug not in roles:
            raise HTTPException(403)
        claims = user_claims(
            config,
            user.subject,
            {"id": slug, "mode": "direct"},
            roles[slug],
            ctx,
            int(time.time()),
        )
        name = info.get("name")
        if isinstance(name, str) and name:
            claims["displayName"] = name[:80]
        return claims

    async def proxy(request):
        path = request.url.path
        if (
            "\\" in path
            or "//" in path
            or path.startswith("/_bi")
            or any(s in {".", ".."} for s in path.split("/"))
            or any(ord(s) < 32 for s in path)
        ):
            raise HTTPException(400)
        query = parse_qsl(
            request.url.query, keep_blank_values=True, max_num_fields=1000
        )
        params = [v for k, v in query if k == "__bi"]
        header = request.headers.getlist("x-bi-context")
        if (
            len(params) > 1
            or len(header) > 1
            or (params and header and params != header)
        ):
            raise HTTPException(400)
        ctx = (params or header or [None])[0]
        static = STATIC.fullmatch(path) and request.method in {"GET", "HEAD"}
        if not static and not ctx and path == "/" and request.method == "GET":
            return await direct(request)
        headers = {
            k: v
            for k, v in request.headers.items()
            if k
            in {
                "accept",
                "accept-language",
                "content-type",
                "x-csrf-token",
                "x-requested-with",
                "user-agent",
            }
        }
        headers.update(
            {
                "host": urlsplit(config.origin).netloc,
                "x-forwarded-proto": "https",
                "accept-encoding": "identity",
                "cookie": "",
                "origin": config.origin,
            }
        )
        ancestors = "'none'"
        if not static:
            if (
                request.method not in {"GET", "HEAD"}
                and request.headers.get("origin") != config.origin
            ):
                raise HTTPException(403)
            claims = await authorize(request, ctx)
            scope = claims["project"]
            dest = request.headers.get("sec-fetch-dest")
            if scope["mode"] == "embed":
                ancestors = config.projects[
                    host.project if host else scope["id"]
                ].origin
                if dest in {"document", "object", "frame", "embed"}:
                    raise HTTPException(403)
                if (dest == "iframe" or not header) and (
                    dest != "iframe"
                    or path != "/" + scope["entryIds"][0]
                    or request.method != "GET"
                    or [(k, v) for k, v in query if k != "__bi"] != [("_embedded", "1")]
                ):
                    raise HTTPException(403)
            elif dest in {"iframe", "frame", "embed", "object"}:
                raise HTTPException(403)
            token = jwt.encode(claims, signer, algorithm="PS256")
            if len(token) > 8192:
                raise HTTPException(403)
            headers.update({"x-dl-project-token": token, "x-dl-project-context": ctx})
        endpoint = UI + quote(path, safe="/@-._~")
        result = await backend.request(
            request.method,
            endpoint,
            headers=headers,
            content=await request.body(),
            params=[(k, v) for k, v in query if k != "__bi"],
            timeout=90,
        )
        if result.is_redirect:
            target = urlsplit(result.headers["location"])
            if (
                static
                or scope["mode"] == "embed"
                or target.scheme
                or target.netloc
                or not target.path.startswith("/")
                or target.path.startswith("//")
                or "\\" in target.path
            ):
                raise HTTPException(403)
            clean = [(k, v) for k, v in parse_qsl(target.query) if k != "__bi"]
            return RedirectResponse(
                target._replace(query=urlencode(clean + [("__bi", ctx)])).geturl(),
                result.status_code,
            )
        kept = {
            k: v
            for k, v in result.headers.items()
            if k
            in {
                "content-type",
                "content-language",
                "content-disposition",
                "content-security-policy",
            }
        }
        response = Response(result.content, result.status_code, headers=kept)
        response.headers.append(
            "Content-Security-Policy", "frame-ancestors " + ancestors
        )
        return response

    app = Starlette(
        lifespan=lifespan,
        routes=[
            Route("/_bi/projects", direct),
            Route("/_bi/open/{project}", direct),
            Route("/_bi/callback", direct),
            Route("/_bi/logout", direct, methods=["POST", "GET"]),
            Route("/_bi/embed/{project}", launch, methods=["POST", "OPTIONS"]),
            Route("/_bi/editor/{project}", launch_editor, methods=["POST", "OPTIONS"]),
            Route(
                "/{rest:path}",
                proxy,
                methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
            ),
        ],
    )

    async def protect(request: Request, call_next):
        if request.url.path == "/_bi/live":
            return Response("ok", media_type="text/plain")
        try:
            if request.headers.get("host") != urlsplit(config.origin).netloc:
                return Response(status_code=400)
            response = await call_next(request)
        except jwt.PyJWTError:
            response = Response(status_code=401)
        except (ValueError, TypeError, KeyError, httpx.HTTPError):
            response = Response(status_code=503)
        response.headers.update(
            {
                "Cache-Control": "private, no-store",
                "Referrer-Policy": "same-origin"
                if request.url.path == "/_bi/logout"
                else "no-referrer",
                "X-Content-Type-Options": "nosniff",
            }
        )
        if "Content-Security-Policy" not in response.headers:
            response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
        return response

    app.add_middleware(BaseHTTPMiddleware, dispatch=protect)
    return app


def from_env():
    if os.environ.get("MULTITENANCY_ENABLED") != "true":
        raise RuntimeError("The project gateway is opt-in only")
    root = Path(os.environ.get("BI_CONFIG_DIR", "/run/bi"))
    try:
        config = Config.model_validate_json((root / "projects.json").read_bytes())
        assert_projects = set(os.environ["MULTITENANCY_PROJECTS"].split(","))
        if config.tenant_ids != assert_projects:
            raise ValueError()
        signer = serialization.load_pem_private_key(
            (root / "private.pem").read_bytes(), password=None
        )
        if not isinstance(signer, RSAPrivateKey) or signer.key_size < 2048:
            raise ValueError()
        client_secret = (
            None if config.host_editor else (root / "oidc-secret").read_text().strip()
        )
        if not config.host_editor and not client_secret:
            raise ValueError()
        keys = {
            k: (root / (k + ".key")).read_text().strip()
            for k, v in config.projects.items()
            if v.reports
        }
        return create_app(config, signer, client_secret, keys)
    except (ValueError, KeyError, TypeError, OSError):
        raise RuntimeError(
            "Invalid project gateway configuration or key material"
        ) from None
