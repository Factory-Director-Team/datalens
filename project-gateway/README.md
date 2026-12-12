# One DataLens installation with separate projects

Use the standalone [project Compose file](../docker-compose.projects.yaml) with the matching project-enabled UI, US, control API and data API. This is an opt-in deployment. Existing installations keep their native login, common tenant and existing embedding flow. Do not layer this file over a stack that publishes the UI.

## Access model

Opening the BI address directly starts Keycloak authorization code login with PKCE. The catalog reads the user's current assignments from UserInfo. Opening a project creates an independent tab context. The same account can edit one project and view another.

| Value in `bi_roles` | Direct access |
| --- | --- |
| `bi:hr:viewer` | Read the entire HR project |
| `bi:sales:editor` | Build and change reports on provisioned sources in Sales |
| `bi:admin` | Select any registered project and administer its connections |
| Missing or unrecognized roles | Empty catalog |

An application iframe has a separate session. The application vouches for the current subject, its data profile and one publication. A direct login, including an administrator login, never expands a frame's access. The frame receives viewer access to its publication and explicit dependencies in the same workbook. Users who should see only published charts do not need a catalog role.

Roles assigned directly to a project cover its entire content. Use a separate tenant in this same deployment when different sets of analysts must use different source permissions. Each connection should have a dedicated read-only role restricted to approved views. A signed report ID cannot enforce a row filter in an unrestricted database. Disable untrusted data sources at the network layer and keep the APIs and database private.

## Setup

1. Build the coordinated revisions of the three service repositories. Pin `BI_UI_IMAGE`, `BI_US_IMAGE`, `BI_CONTROL_IMAGE`, `BI_DATA_IMAGE` and `BI_POSTGRES_IMAGE` to the reviewed images. Retain the versions as a single release manifest. Never start a project-enabled stack with a legacy service image. Before merging changes back upstream, check all existing deployments that follow floating image tags.
2. Register a confidential Keycloak client with the exact callback `https://dashboards.example.org/_bi/callback`. Enable standard flow, S256 and RS256 ID tokens. Map the project's client roles to the multivalued string array `bi_roles` on UserInfo. Grant roles through groups. Only use the issuer and identity namespace trusted by the integrated applications.
3. Set `BI_CONFIG_DIR` to a protected directory outside the checkout, readable by container UID 65532. Copy [projects.example.json](projects.example.json) to `projects.json` there and replace the sample IDs. Add a PKCS#8 RSA private key of at least 2048 bits as `private.pem`, the confidential client secret as `oidc-secret` and one independent random application secret per integration as `<project>.key`. No application key is needed for projects with only a title. Use a secrets manager and restrict access to this directory. The private key belongs only to the gateway.
4. In a protected environment supply the corresponding public PEM in `BI_PUBLIC_KEY`, a URL-safe random `BI_DB_PASSWORD`, a DataLens connector encryption key in `BI_CRYPTO_KEY`, a random `BI_COOKIE_SECRET` and the complete comma-separated project list in `MULTITENANCY_PROJECTS`. For the example the list is `hr,sales`. Both files must define exactly the same projects. Keep the connector key stable across upgrades. The gateway fails closed on a configuration mismatch.
5. Use a new metadata volume. The US migration provisions tenants and a restricted PostgreSQL role with row-level policies. With external databases the migration user needs permission to create the role or an administrator must pre-provision `datalens_us_request` as NOLOGIN NOINHERIT NOBYPASSRLS and permit the application to use SET ROLE. The local Compose stack includes PostgreSQL.
6. Connect only the query services' sources network to approved data sources. Bind the TLS reverse proxy to the gateway on loopback or its ingress network. Preserve the external Host, original Origin, fetch metadata and CSP headers. Do not add a blanket X-Frame-Options header over a permitted iframe. Omit callback query strings, request bodies, authorization and cookies from access logs. Limit request sizes and rates at ingress.

Validate with `docker compose -f docker-compose.projects.yaml config --quiet`. For an isolated installation, use `docker compose -f docker-compose.projects.yaml up -d --build`. The unencrypted loopback listener defaults to port 18080. The gateway uses a single worker, bounded in-memory context tables, 30-minute sessions and 45-second signed internal tokens. Restarts clear sessions. High availability requires shared storage for challenges and sessions with atomic consumption. Check `/_bi/live` internally, monitor dependency failures and test an authenticated report before publishing the site.

## Integration API

Both sites must be HTTPS origins on the same site. The application embeds a frame after these steps.

1. Its server creates a random, single-use, 32-byte URL-safe unpadded code for an authenticated application session and one publication. Expire codes after 30 seconds. Never encode the application session cookie in the code.
2. The parent script calls `POST /_bi/embed/<project>` on the BI origin using fetch with credentials included, redirect mode error and a JSON object containing only `code`. The gateway checks the exact registered Origin. The parent CSP must allow connect-src and frame-src to that BI origin.
3. The gateway calls the project's fixed HTTPS verification URL using POST with the project key as bearer authorization. The JSON body contains `action` equal to `exchange` and `token` equal to the single-use code. The application consumes it atomically, checks identity and access, then returns `sub`, `project`, `report`, `profile` and a server-only opaque `grant`. The profile must match the configured 64-character digest for that publication. The grant must expire no later than its source session.
4. Return the publication's encoded workbook ID and object IDs only through trusted configuration. The first entry in `entries` identifies the root dashboard or chart. Include its published charts, datasets and connections. An entry must be in the configured workbook. The gateway returns a relative `url` bound to a separate Secure, HttpOnly cookie. The browser loads this URL in the iframe. A copied URL alone confers no access.
5. Subsequent requests trigger the same verification POST with `action` equal to `check` and the grant in `token`. Return the same four claims without the grant after checking the live source session and its current data profile. Reject revoked grants, changed profiles or inaccessible reports. The gateway never trusts an application ID supplied in the browser body. A browser tab selector named `__bi` or `x-bi-context` only works with its matching cookie. The gateway strips client credentials and mints a fresh PS256 token with the effective role for that context.

## Pilot and rollback

Use two projects, two open tabs and a published report on synthetic views. Verify that a direct editor can save a workbook, a viewer cannot, and a frame cannot navigate the catalog or load another chart even in its own project. Remove the user's application permission and confirm the next query is refused. Also verify the legacy stack without the new mode. Keep public links, anonymous embeds, data export, result caches and unscoped service integrations disabled in the pilot.

Back up metadata, publication mappings and encryption keys together. To roll back, first close ingress. Restore the last compatible project-aware stack or a matching pre-migration snapshot. Never switch off project isolation on a populated multi-project database.

Run the gateway tests with Python 3.12 from this directory after installing `requirements.txt` and pytest. Use `python -m pytest -q`. The suite uses a real ASGI gateway, test signing keys and synthetic responses for Keycloak, the host application and UI.

## Host-managed editor sessions

An application with its own SSO can also serve as the identity provider for its own editor. This is a separate, optional deployment mode for a single integrated application. Leave `host_editor` unset to retain the default Keycloak login and role mapping.

Configure `host_editor` with a logical project and a fixed path to a login page on the registered application origin. Every publication must have a separate `tenant` matching the logical project name, a hyphen and the first 16 hexadecimal characters of its verified profile. Publications for one profile share that tenant. The gateway rejects collisions between profiles and disallows an unrestricted direct login to the shared project. Include the logical project and the complete set of physical tenant names in `MULTITENANCY_PROJECTS`. Create isolated copies of the workbooks and scoped read-only connections in their corresponding tenants before switching.

A direct visit or a link to `/_bi/open/<project>` starts a top-level navigation to the host login page. The host checks its SSO session, access to the profile and edit authorization, then issues a short-lived single-use code using a same-origin POST protected by CSRF. Its page exchanges that code with `POST /_bi/editor/<project>` using the same JSON and Origin requirements as the iframe flow. Verification uses the distinct actions `editor_exchange` and `editor_check` and requires `purpose: "editor"` on both responses. The gateway chooses the tenant from the verified profile and the trusted registry. The application cannot request an administrative role. The editor uses a separate host-only login cookie. A reverse proxy must preserve the matching frame cookie on frame requests and the login cookie on direct requests. Never forward the application's credentials upstream.

Opening the editor does not promote existing frames. Recheck the live host session for every data request. Test that the two code types cannot be interchanged, that changing profiles invalidates open contexts and that the host's logout closes both modes. Keep the publication dependency list up to date when adding new charts.
