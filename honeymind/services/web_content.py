"""
Fake web application content.

Kept separate from the server logic so the site can be edited -- new bait
pages, different branding -- without touching request handling or the
intelligence pipeline.

Everything here must agree with the SSH fake filesystem. `/var/www/html/
config.php` exists in both, with the same credentials. An attacker who reads
the file over SSH and then requests it over HTTP sees one coherent machine,
and that cross-service consistency is very difficult to fake convincingly.
"""

from __future__ import annotations

from honeymind.config import PERSONA as P

COMPANY = "Acme Internal"

# --------------------------------------------------------------------------
# Shared chrome
# --------------------------------------------------------------------------

_BASE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,
    Helvetica,Arial,sans-serif;background:#f4f6f8;margin:0;color:#1f2933}}
  .wrap{{max-width:960px;margin:0 auto;padding:32px 20px}}
  .card{{background:#fff;border:1px solid #dfe3e8;border-radius:6px;
    padding:28px;box-shadow:0 1px 3px rgba(0,0,0,.06)}}
  h1{{font-size:22px;margin:0 0 6px}}
  h2{{font-size:16px;margin:24px 0 10px;color:#3e4c59}}
  .muted{{color:#7b8794;font-size:13px}}
  label{{display:block;font-size:13px;font-weight:600;margin:14px 0 5px}}
  input[type=text],input[type=password]{{width:100%;padding:9px 11px;
    border:1px solid #cbd2d9;border-radius:4px;font-size:14px;
    box-sizing:border-box}}
  button{{margin-top:18px;background:#1f6feb;color:#fff;border:0;
    border-radius:4px;padding:10px 18px;font-size:14px;cursor:pointer}}
  .err{{background:#fdecea;border:1px solid #f5c2c0;color:#a4231f;
    padding:10px 12px;border-radius:4px;font-size:13.5px;margin-top:14px}}
  table{{width:100%;border-collapse:collapse;font-size:13.5px;margin-top:8px}}
  th{{text-align:left;color:#7b8794;font-size:11px;text-transform:uppercase;
    letter-spacing:.5px;padding:8px;border-bottom:1px solid #e4e7eb}}
  td{{padding:8px;border-bottom:1px solid #f0f2f4}}
  nav a{{margin-right:16px;color:#1f6feb;text-decoration:none;font-size:14px}}
  footer{{margin-top:28px;color:#9aa5b1;font-size:12px}}
  code{{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}}
</style>
</head>
<body><div class="wrap">{body}
<footer>{COMPANY} &middot; {host} &middot; powered by nginx/1.18.0
</footer></div></body></html>"""


def page(title: str, body: str) -> str:
    return _BASE.format(title=title, body=body, COMPANY=COMPANY, host=P.hostname)


# --------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------

INDEX = page(
    "Acme Internal Portal",
    f"""
<div class="card">
  <h1>{COMPANY} Portal</h1>
  <p class="muted">Authorised personnel only. All access is logged.</p>
  <nav style="margin-top:18px">
    <a href="/login">Staff Login</a>
    <a href="/api/v1/status">API Status</a>
    <a href="/docs">Documentation</a>
  </nav>
  <h2>Service notices</h2>
  <table>
    <tr><th>Date</th><th>Notice</th></tr>
    <tr><td>2024-06-12</td><td>Scheduled maintenance window Sunday 02:00 UTC
      </td></tr>
    <tr><td>2024-06-03</td><td>Password rotation policy now enforced
      quarterly</td></tr>
    <tr><td>2024-05-28</td><td>Legacy upload endpoint deprecated &mdash;
      migrate to /api/v2</td></tr>
  </table>
</div>""",
)


def login_page(error: str = "") -> str:
    err = f'<div class="err">{error}</div>' if error else ""
    return page(
        "Staff Login — Acme Internal",
        f"""
<div class="card" style="max-width:420px;margin:60px auto">
  <h1>Staff Login</h1>
  <p class="muted">Sign in with your domain credentials.</p>
  <form method="POST" action="/login">
    <label for="username">Username</label>
    <input type="text" id="username" name="username" autocomplete="username"
      autofocus>
    <label for="password">Password</label>
    <input type="password" id="password" name="password"
      autocomplete="current-password">
    <button type="submit">Sign in</button>
  </form>{err}
  <p class="muted" style="margin-top:20px">
    Locked out? Contact <code>it-helpdesk@acme-internal.com</code>
  </p>
</div>""",
    )


ADMIN = page(
    "Administration — Acme Internal",
    f"""
<div class="card">
  <h1>Administration</h1>
  <p class="muted">Signed in as <code>portal_admin</code></p>
  <nav style="margin:16px 0">
    <a href="/admin/users">Users</a>
    <a href="/admin/backup">Backups</a>
    <a href="/admin/config">Configuration</a>
    <a href="/upload.php">File Upload</a>
  </nav>
  <h2>Recent activity</h2>
  <table>
    <tr><th>Time</th><th>User</th><th>Action</th></tr>
    <tr><td>14:22:17</td><td>svc_backup</td><td>Nightly dump completed
      (412 MB)</td></tr>
    <tr><td>09:41:33</td><td>ubuntu</td><td>Restarted nginx</td></tr>
    <tr><td>02:00:04</td><td>root</td><td>Ran /opt/scripts/db_backup.sh
      </td></tr>
  </table>
  <h2>System</h2>
  <table>
    <tr><td>Host</td><td><code>{P.hostname}</code></td></tr>
    <tr><td>OS</td><td>{P.distro_name} {P.distro_version}</td></tr>
    <tr><td>Database</td><td><code>10.0.3.12 / acme_portal</code></td></tr>
    <tr><td>Disk</td><td>{P.disk_used} of {P.disk_total} used</td></tr>
  </table>
</div>""",
)


UPLOAD = page(
    "File Upload — Acme Internal",
    """
<div class="card" style="max-width:520px;margin:40px auto">
  <h1>File Upload</h1>
  <p class="muted">Upload reports to the shared directory.</p>
  <form method="POST" action="/upload.php" enctype="multipart/form-data">
    <label for="file">Select file</label>
    <input type="file" id="file" name="file">
    <button type="submit">Upload</button>
  </form>
  <p class="muted" style="margin-top:18px">
    Files are stored in <code>/var/www/html/uploads/</code>
  </p>
</div>""",
)


DOCS = page(
    "API Documentation — Acme Internal",
    """
<div class="card">
  <h1>API Documentation</h1>
  <h2>Endpoints</h2>
  <table>
    <tr><th>Method</th><th>Path</th><th>Description</th></tr>
    <tr><td>GET</td><td><code>/api/v1/status</code></td>
      <td>Service health</td></tr>
    <tr><td>GET</td><td><code>/api/v1/users</code></td>
      <td>List users (requires token)</td></tr>
    <tr><td>GET</td><td><code>/api/v1/reports?id=</code></td>
      <td>Fetch report by id</td></tr>
    <tr><td>POST</td><td><code>/api/v1/export</code></td>
      <td>Trigger data export</td></tr>
  </table>
  <p class="muted" style="margin-top:16px">
    Authenticate with <code>Authorization: Bearer &lt;token&gt;</code>.
    Tokens are issued by the platform team.</p>
</div>""",
)


# Cross-service bait: byte-identical to the SSH fake filesystem entry, so an
# attacker who reads it both ways sees the same machine.
DOT_ENV = """APP_NAME="Acme Internal Portal"
APP_ENV=production
APP_DEBUG=false
APP_URL=http://prod-web-01.internal

DB_CONNECTION=mysql
DB_HOST=10.0.3.12
DB_PORT=3306
DB_DATABASE=acme_portal
DB_USERNAME=portal_admin
DB_PASSWORD=Str0ng!P@ssw0rd_2023

MAIL_HOST=smtp.acme-internal.com
MAIL_USERNAME=noreply@acme-internal.com
MAIL_PASSWORD=M@ilS3rv3r!2023

API_KEY=ak_live_9f3c1a2b4d5e6f708192a3b4c5d6e7f8
JWT_SECRET=b7f4c1e9a2d5308176c4e0f9b3a8d2516e7c0f4a9b2d5813
"""

# Requesting config.php on a real server returns nothing -- PHP executes it.
# Returning the source would be a giveaway that no PHP handler exists.
CONFIG_PHP_RENDERED = ""

NGINX_404 = """<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.18.0 (Ubuntu)</center>
</body>
</html>
"""

NGINX_403 = """<html>
<head><title>403 Forbidden</title></head>
<body>
<center><h1>403 Forbidden</h1></center>
<hr><center>nginx/1.18.0 (Ubuntu)</center>
</body>
</html>
"""

NGINX_500 = """<html>
<head><title>500 Internal Server Error</title></head>
<body>
<center><h1>500 Internal Server Error</h1></center>
<hr><center>nginx/1.18.0 (Ubuntu)</center>
</body>
</html>
"""

ROBOTS = """User-agent: *
Disallow: /admin/
Disallow: /api/
Disallow: /backup/
Disallow: /uploads/
Disallow: /internal/
"""

# API responses -- plausible JSON that reveals a little, to reward probing.
API_STATUS = {
    "status": "ok",
    "service": "acme-portal-api",
    "version": "1.4.2",
    "host": P.hostname,
    "uptime_seconds": P.uptime_days * 86400,
    "database": "connected",
    "cache": "connected",
}

API_USERS_UNAUTH = {
    "error": "unauthorized",
    "message": "Missing or invalid Authorization header",
    "code": 401,
}

API_USERS = {
    "users": [
        {
            "id": 1,
            "username": "portal_admin",
            "role": "administrator",
            "email": "admin@acme-internal.com",
            "last_login": "2024-06-15",
        },
        {
            "id": 2,
            "username": "jsmith",
            "role": "editor",
            "email": "j.smith@acme-internal.com",
            "last_login": "2024-06-14",
        },
        {
            "id": 3,
            "username": "svc_backup",
            "role": "service",
            "email": "ops@acme-internal.com",
            "last_login": "2024-06-15",
        },
    ],
    "total": 3,
}


__all__ = [
    "ADMIN",
    "API_STATUS",
    "API_USERS",
    "API_USERS_UNAUTH",
    "CONFIG_PHP_RENDERED",
    "DOCS",
    "DOT_ENV",
    "INDEX",
    "NGINX_403",
    "NGINX_404",
    "NGINX_500",
    "ROBOTS",
    "UPLOAD",
    "login_page",
    "page",
]
