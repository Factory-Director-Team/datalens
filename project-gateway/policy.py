"""One deployment, separate role resolution for interactive and embedded access."""

import base64
import hashlib
import re
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

Slug = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,62}$")]
Entry = Annotated[str, Field(pattern=r"^[a-z0-9]{13}$")]
Profile = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Publication(StrictModel):
    profile: Profile
    tenant: Slug | None = None
    workbook: Entry
    entries: list[Entry] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def unique(self):
        if len(set(self.entries)) != len(self.entries):
            raise ValueError("Duplicate dependency")
        return self


class Project(StrictModel):
    title: str = Field(min_length=1, max_length=80)
    origin: str | None = None
    verify: str | None = None
    reports: dict[Slug, Publication] = Field(default_factory=dict)


def https(address, origin_only=False):
    parsed = urlsplit(address)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or (origin_only and parsed.path)
        or re.search(r"[\\\s]", address)
    ):
        raise ValueError("Expected HTTPS address")
    return address


class HostEditor(StrictModel):
    project: Slug
    path: Annotated[str, Field(pattern=r"^/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+/?$")]


class Config(StrictModel):
    origin: str
    issuer: str
    client: Slug
    projects: dict[Slug, Project] = Field(min_length=1)
    host_editor: HostEditor | None = None

    @property
    def tenant_ids(self):
        return set(self.projects) | {
            r.tenant
            for p in self.projects.values()
            for r in p.reports.values()
            if r.tenant
        }

    @model_validator(mode="after")
    def check(self):
        https(self.origin, True)
        https(self.issuer)
        if self.issuer.endswith("/") or "common" in self.projects:
            raise ValueError("Invalid issuer or project")
        profiles = {}
        if self.host_editor and (
            set(self.projects) != {self.host_editor.project}
            or not self.projects[self.host_editor.project].reports
        ):
            raise ValueError("Host editor requires one publishing application")
        origins = set()
        for project in self.projects.values():
            if project.reports or project.origin or project.verify:
                if not (project.origin and project.verify and project.reports):
                    raise ValueError("Incomplete publication configuration")
                https(project.origin, True)
                https(project.verify)
                if project.origin in origins or project.origin == self.origin:
                    raise ValueError("Application must have its own origin")
                origins.add(project.origin)
                for report in project.reports.values():
                    if self.host_editor:
                        if (
                            report.tenant
                            != f"{self.host_editor.project}-{report.profile[:16]}"
                        ):
                            raise ValueError("Missing or incorrect profile tenant")
                        if (
                            profiles.setdefault(report.tenant, report.profile)
                            != report.profile
                        ):
                            raise ValueError("Two profiles cannot share a tenant")
                    elif report.tenant is not None:
                        raise ValueError("Profile tenants require a host editor")
        return self


def memberships(config, userinfo):
    roles = userinfo.get("bi_roles")
    if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
        return {}
    result = {}
    for slug in config.projects:
        if "bi:admin" in roles:
            result[slug] = "admin"
        elif f"bi:{slug}:editor" in roles:
            result[slug] = "editor"
        elif f"bi:{slug}:viewer" in roles:
            result[slug] = "viewer"
    return result


def subject_id(issuer, sub):
    # Stable, per-issuer identifier for US audit fields. Never reuse the shared SSO account.
    raw = hashlib.sha256(f"{issuer}\0{sub}".encode()).digest()
    return base64.b32encode(raw).decode().lower()[:13]


def resolve_publication(config, slug, auth):
    if auth.get("project") != slug or not isinstance(auth.get("report"), str):
        return None
    report = config.projects[slug].reports.get(auth["report"])
    if not report or auth.get("profile") != report.profile:
        return None
    return {
        "id": report.tenant or slug,
        "mode": "embed",
        "workbookId": report.workbook,
        "entryIds": report.entries,
    }


def user_claims(config, subject, scope, role, sid, now):
    if scope["mode"] == "embed":
        role = "viewer"
    return {
        "type": "user",
        "userId": subject_id(config.issuer, subject),
        "sessionId": sid,
        "roles": ["datalens." + role],
        "project": scope,
        "iat": now,
        "exp": now + 45,
    }
