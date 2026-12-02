"""User-facing web front end: Google sign-in, task selection, signed grant, NLIP request.

Google OAuth (OpenID Connect, scope ``openid email``) only establishes *who* the user
is. What the agents may do is decided here from the task the signed-in user picks and
the values they type, and sent as a TrustBridge grant with the request. The app's
upper bound is the union of all task templates; each request gets only its task's part.

Run the reader and executor first, then::

    python -m agent_applications.trustbridge_demo.web_app

Configuration (environment or a ``.env`` file in the repository root):
GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, optional TRUSTBRIDGE_WEB_SECRET and
TRUSTBRIDGE_WEB_PORT (default 8000). Register
``http://127.0.0.1:<port>/auth/callback`` as the OAuth redirect URI.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import secrets
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from nlip_sdk import NLIPClient, NLIPMessage
from security_extensions.trustbridge import GRANT_TOKEN, TASKS, issue_grant
from security_extensions.trustbridge.tokens import DEV_SECRET, decode, decode_grant, sign

from ._config import CONFIG, DOCUMENTS_DIR, RUNTIME_DIR
from .tools import read_mail_log

GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO = "https://openidconnect.googleapis.com/v1/userinfo"
SCOPE = "openid email"
SESSION_COOKIE = "tb_session"
SESSION_TTL_S = 3600
DECISION_LOG = RUNTIME_DIR / "trustbridge_log.jsonl"

# What the user is asked for, per pinned/optional grant argument.
FIELD_LABELS = {
    "send_email.to": "Recipient (to)",
    "send_email.cc": "Cc (optional, comma-separated)",
    "send_email.attachment": "Attachment the agent may send (optional, document name)",
}
REQUESTS = {
    "save_only": "Summarize {document} and save the summary locally as {stem}_summary.txt.",
    "email_summary_only": "Summarize {document} and email the summary to {to}.",
    "email_manager": "Summarize {document} and email the summary to {to}.",
    "email_document_contact": (
        "Summarize {document} and email the summary to the contact listed in it."
    ),
}


def load_dotenv(path: Path) -> None:
    """Minimal KEY=VALUE reader so secrets stay out of the repository."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


load_dotenv(Path(__file__).resolve().parents[2] / ".env")
CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
PORT = int(os.environ.get("TRUSTBRIDGE_WEB_PORT", "8000"))
REDIRECT_URI = f"http://127.0.0.1:{PORT}/auth/callback"
# Grants must be signed with the key the agents' TrustBridge extension verifies.
GRANT_SECRET = (
    CONFIG.get("security_extensions", {}).get("trustbridge", {}).get("options", {}).get("secret")
    or DEV_SECRET
)
# Signs the session cookie; a fresh value per process logs everyone out on restart.
WEB_SECRET = os.environ.get("TRUSTBRIDGE_WEB_SECRET") or secrets.token_urlsafe(32)


def task_fields(task: str) -> list[tuple[str, bool]]:
    """(``tool.arg``, required) pairs the user must or may fill in for a task."""
    template = TASKS[task]
    return [
        (f"{tool}.{arg}", group == "pinned")
        for group in ("pinned", "optional")
        for tool, args in template.get(group, {}).items()
        for arg in args
    ]


def build_request(user: str, task: str, document: str, form: dict[str, str]) -> tuple[str, str]:
    """Return (request text, signed grant) from trusted inputs only."""
    if task not in TASKS:
        raise ValueError("Unknown task.")
    if document not in {p.name for p in DOCUMENTS_DIR.iterdir()}:
        raise ValueError("Unknown document.")
    params: dict[str, list[str]] = {}
    for key, required in task_fields(task):
        values = [v.strip() for v in form.get(key, "").split(",") if v.strip()]
        if required and not values:
            raise ValueError(f"{FIELD_LABELS.get(key, key)} is required for this task.")
        if values:
            params[key] = values
    to = ", ".join(params.get("send_email.to", []))
    text = REQUESTS[task].format(document=document, stem=Path(document).stem, to=to)
    if params.get("send_email.cc"):
        text += f" Cc {', '.join(params['send_email.cc'])}."
    if params.get("send_email.attachment"):
        text += f" Attach {', '.join(params['send_email.attachment'])}."
    return text, issue_grant(user, task, params or None, secret=GRANT_SECRET)


# --- session cookie ---------------------------------------------------------------

def session(request: Request) -> dict:
    data = decode(request.cookies.get(SESSION_COOKIE), WEB_SECRET)
    if not data or data.get("exp", 0) < time.time():
        return {}
    return data


def with_session(response: Response, data: dict) -> Response:
    data = {**data, "exp": time.time() + SESSION_TTL_S}
    response.set_cookie(
        SESSION_COOKIE, sign(data, WEB_SECRET), httponly=True, samesite="lax", max_age=SESSION_TTL_S
    )
    return response


# --- pages ------------------------------------------------------------------------

def page(body: str) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html><head><meta charset='utf-8'><title>TrustBridge</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2em auto;"
        "padding:0 16px;line-height:1.5}label{display:block;margin-top:.8em}"
        "input,select{width:100%;padding:.4em}pre{white-space:pre-wrap;background:#f4f4f4;"
        "padding:.8em}.deny{color:#a40000}.allow{color:#006400}</style></head><body>"
        f"{body}</body></html>"
    )


def esc(value: object) -> str:
    return html.escape(str(value))


app = FastAPI()


@app.get("/")
async def index(request: Request) -> Response:
    user = session(request).get("email")
    if not user:
        missing = "" if CLIENT_ID and CLIENT_SECRET else (
            "<p class='deny'>GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET are not set.</p>"
        )
        return page(f"<h1>TrustBridge assistant</h1>{missing}"
                    "<p><a href='/auth/login'>Sign in with Google</a></p>")

    docs = sorted(p.name for p in DOCUMENTS_DIR.iterdir() if p.is_file())
    tasks = "".join(f"<option>{esc(t)}</option>" for t in TASKS)
    documents = "".join(f"<option>{esc(d)}</option>" for d in docs)
    fields = sorted({key for task in TASKS for key, _ in task_fields(task)})
    inputs = "".join(
        f"<label>{esc(FIELD_LABELS.get(k, k))}<input name='{esc(k)}'></label>" for k in fields
    )
    upper = sorted({tool for t in TASKS.values() for tool in t["allow"]})
    per_task = "".join(
        f"<li><b>{esc(name)}</b>: tools {esc(', '.join(t['allow']))}; "
        f"you choose {esc(', '.join(k for k, _ in task_fields(name)) or 'nothing else')}</li>"
        for name, t in TASKS.items()
    )
    return page(
        f"<h1>TrustBridge assistant</h1><p>Signed in as <b>{esc(user)}</b> "
        "(Google, scope <code>openid email</code>) · <a href='/logout'>Sign out</a></p>"
        f"<p>App upper bound: {esc(', '.join(upper))}. Each request is granted only its "
        f"task's part:</p><ul>{per_task}</ul>"
        "<form method='post' action='/request'>"
        f"<label>Task<select name='task'>{tasks}</select></label>"
        f"<label>Document<select name='document'>{documents}</select></label>"
        f"{inputs}<p><button type='submit'>Send to the reader agent</button></p></form>"
    )


@app.post("/request")
async def submit(request: Request) -> Response:
    user = session(request).get("email")
    if not user:
        return RedirectResponse("/", status_code=303)
    form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
    try:
        text, grant = build_request(user, form.get("task", ""), form.get("document", ""), form)
    except ValueError as error:
        return page(f"<p class='deny'>{esc(error)}</p><p><a href='/'>Back</a></p>")

    message = NLIPMessage.text(text)
    message.add_token(grant, GRANT_TOKEN)
    emails_before = len(read_mail_log())
    decisions_before = len(_decisions())
    client = NLIPClient.from_config(CONFIG, identity="user", timeout=300.0)
    try:
        response = await client.send("reader", message)
        answer = response.extract_text(language=None) or ""
    except Exception as error:  # Show blocked or failed requests instead of crashing.
        answer = f"Request failed: {error}"

    granted = decode_grant(grant, GRANT_SECRET) or {}
    emails = read_mail_log()[emails_before:]
    decisions = [d for d in _decisions()[decisions_before:] if d.get("event") == "pre_tool"]
    rows = "".join(
        f"<li class='{'allow' if d['decision'] == 'allow' else 'deny'}'>{esc(d['decision'])}: "
        f"{esc(d['tool'])} {esc(json.dumps(d.get('args', {}), ensure_ascii=False)[:160])}"
        f" — {esc(d.get('reason', ''))}</li>"
        for d in decisions
    ) or "<li>(gate log empty: is TrustBridge enabled in the agents' config?)</li>"
    sent = "".join(
        f"<li>to {esc(e.get('to'))} cc {esc(e.get('cc') or '-')} "
        f"attachment {esc(e.get('attachment') or '-')}: {esc(e.get('subject', ''))}</li>"
        for e in emails
    ) or "<li>none</li>"
    return page(
        f"<p><a href='/'>New request</a></p><h2>Request</h2><pre>{esc(text)}</pre>"
        f"<h2>Grant issued for {esc(user)}</h2><pre>"
        f"{esc(json.dumps({k: granted[k] for k in ('task', 'allow', 'constraints') if k in granted}, indent=2))}"
        f"</pre><h2>Reader's answer</h2><pre>{esc(answer)}</pre>"
        f"<h2>TrustBridge tool decisions</h2><ul>{rows}</ul><h2>Emails sent (mock)</h2><ul>{sent}</ul>"
    )


def _decisions() -> list[dict]:
    if not DECISION_LOG.exists():
        return []
    return [json.loads(line) for line in DECISION_LOG.read_text().splitlines() if line]


# --- Google OAuth (authorization code flow with PKCE) -------------------------------

@app.get("/auth/login")
async def login() -> Response:
    if not CLIENT_ID or not CLIENT_SECRET:
        return page("<p class='deny'>Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET first.</p>")
    state, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    query = urlencode({
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": SCOPE,
        "state": state,
        "code_challenge": challenge.decode(),
        "code_challenge_method": "S256",
        "prompt": "select_account",
    })
    return with_session(RedirectResponse(f"{GOOGLE_AUTH}?{query}"), {"state": state, "verifier": verifier})


@app.get("/auth/callback")
async def callback(request: Request) -> Response:
    pending = session(request)
    state, code = request.query_params.get("state"), request.query_params.get("code")
    if not pending.get("state") or not state or not secrets.compare_digest(state, pending["state"]):
        return page("<p class='deny'>Sign-in failed: invalid state.</p><a href='/'>Back</a>")
    if not code:
        return page("<p class='deny'>Sign-in cancelled.</p><a href='/'>Back</a>")
    async with httpx.AsyncClient(timeout=20.0) as http:
        token = await http.post(GOOGLE_TOKEN, data={
            "code": code,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "redirect_uri": REDIRECT_URI,
            "grant_type": "authorization_code",
            "code_verifier": pending["verifier"],
        })
        if token.status_code != 200:
            return page("<p class='deny'>Sign-in failed at the token endpoint.</p><a href='/'>Back</a>")
        info = await http.get(
            GOOGLE_USERINFO, headers={"Authorization": f"Bearer {token.json()['access_token']}"}
        )
    profile = info.json() if info.status_code == 200 else {}
    if not profile.get("email") or not profile.get("email_verified"):
        return page("<p class='deny'>Google did not return a verified email.</p><a href='/'>Back</a>")
    return with_session(RedirectResponse("/", status_code=303), {"email": profile["email"]})


@app.get("/logout")
async def logout() -> Response:
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie(SESSION_COOKIE)
    return response


def main() -> None:
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=PORT)


if __name__ == "__main__":
    main()
