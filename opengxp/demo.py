"""Local walkthrough of the audit chain. Stdlib only, bound to localhost.

    python -m opengxp.demo
    python -m opengxp.demo 8765
"""
import html
import secrets
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import open_system

DEMO_PASSWORD = "demo-pass"
MAX_BODY = 64_768

NOTICES = {
    "refused": "SQLite refused the edit. The audit table is append-only.",
    "landed": "The edit was written. The append-only trigger is gone, and verification fails.",
    "broken": "The trigger was removed and the first event was rewritten. Verification fails.",
}


def seed():
    """One controlled document, edited once and approved by a second person."""
    system = open_system()
    system.create_user("ada", "Ada Author", ["author"], DEMO_PASSWORD)
    system.create_user("quinn", "Quinn Approver", ["qa"], DEMO_PASSWORD)
    ada, quinn = system.user("ada"), system.user("quinn")
    doc = system.create(ada, "dms.document", {
        "title": "Cleaning procedure",
        "doc_code": "SOP-7",
        "content": "Wipe contact surfaces.",
    })
    system.update(ada, doc["id"], {"content": "Wipe contact surfaces, then rinse."}, "Clarified the rinse.")
    system.transition(ada, doc["id"], "submit_for_review")
    system.transition(quinn, doc["id"], "approve", DEMO_PASSWORD)
    return system


def _esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def _describe(event):
    detail = event["detail"] if isinstance(event["detail"], dict) else {}
    action = event["action"]
    if action == "user.create":
        return "Account created for " + str(detail.get("username", ""))
    if action == "record.create":
        return "Record created (" + str(detail.get("number", "")) + ")"
    if action == "record.update":
        text = "Record edited"
        if event.get("reason"):
            text += " · " + str(event["reason"])
        return text
    if action == "record.transition":
        return str(detail.get("from", "")) + " to " + str(detail.get("to", ""))
    if action == "esign":
        return "Signed · " + str(detail.get("meaning", ""))
    if action == "record.link":
        return "Linked record"
    return str(action)


def _clock(ts):
    text = str(ts)
    if "T" in text:
        text = text.replace("T", " ")
        text = text.split("+")[0].split(".")[0] + " UTC"
    return text


def page(system, token, notice=None):
    ok, bad = system.verify_audit_chain()
    events = system.audit()
    docs = system.find("dms.document")
    doc = docs[-1] if docs else None
    if ok:
        status_class, status = "ok", f"Chain intact · {len(events)} events"
    else:
        status_class, status = "bad", f"Chain broken at event {bad}"

    if doc is None:
        record = "<p>No document in this database.</p>"
    else:
        signatures = system.signatures(doc["id"])
        versions = system.versions(doc["id"])
        sig_html = "".join(
            f"<li>Signed by {_esc(item['full_name'])} · {_esc(item['meaning'])}</li>"
            for item in signatures
        ) or "<li>No signatures yet.</li>"
        ver_html = "".join(
            "<li>v{version} {state} · {content}</li>".format(
                version=_esc(item["version"]),
                state=_esc(item["state"]),
                content=_esc(item["data"].get("content", "")),
            )
            for item in versions
        )
        record = f"""
        <article class="card">
          <h2>{_esc(doc["number"])} · {_esc(doc["data"].get("title", ""))}</h2>
          <p>{_esc(doc["data"].get("doc_code", ""))} · state <strong>{_esc(doc["state"])}</strong>
             · version {_esc(doc["version"])}</p>
          <p>{_esc(doc["data"].get("content", ""))}</p>
          <h3>Signatures</h3>
          <ul>{sig_html}</ul>
          <h3>Versions kept</h3>
          <ol class="versions">{ver_html}</ol>
        </article>
        """

    items = []
    for event in events:
        items.append(
            "<li>"
            f"<span class=\"seq\">{_esc(event['seq'])}</span>"
            f"<span class=\"what\">{_esc(_describe(event))}</span>"
            f"<span class=\"meta\">{_esc(event['username'])} · {_esc(_clock(event['ts']))}</span>"
            f"<code class=\"hash\">{_esc(event['hash'])}</code>"
            "</li>"
        )
    note = f"<p class=\"notice\">{_esc(NOTICES[notice])}</p>" if notice in NOTICES else ""
    chain = "".join(items) or "<li>No events yet.</li>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>OpenGxP audit chain</title>
<style>
:root {{
  color-scheme: light;
  --bg: #f4f1ea;
  --ink: #1c1915;
  --muted: #3f3933;
  --line: #d9d3c7;
  --paper: #fffdf8;
  --bad: #7a3412;
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    color-scheme: dark;
    --bg: #141311;
    --ink: #f3efe6;
    --muted: #d2cbc0;
    --line: #3a362f;
    --paper: #1c1a17;
    --bad: #f0b088;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font: 17px/1.5 Georgia, "Iowan Old Style", Palatino, "Palatino Linotype", serif;
}}
.skip {{
  position: absolute;
  left: 0.75rem;
  top: -3rem;
  background: var(--ink);
  color: var(--bg);
  padding: 0.5rem 0.8rem;
}}
.skip:focus {{ top: 0.75rem; }}
main {{ max-width: 40rem; margin: 0 auto; padding: 1.5rem 1rem 3rem; }}
.eyebrow {{ letter-spacing: 0.04em; text-transform: uppercase; font-size: 0.82rem; margin: 0; }}
h1 {{ font-size: 1.8rem; line-height: 1.25; font-weight: 600; margin: 0.4rem 0 0.6rem; }}
h2 {{ font-size: 1.25rem; font-weight: 600; margin: 0 0 0.4rem; }}
h3 {{ font-size: 1rem; font-weight: 600; margin: 1rem 0 0.3rem; }}
p {{ margin: 0.5rem 0; }}
a {{ color: inherit; }}
a:focus-visible, button:focus-visible {{ outline: 2px solid var(--ink); outline-offset: 3px; }}
.status {{
  margin: 1rem 0;
  padding: 0.75rem 1rem;
  border: 1px solid var(--ink);
  border-left-width: 6px;
}}
.status.bad {{ border-left-color: var(--bad); }}
.notice {{ margin-top: 0; }}
.card, .chain li {{
  background: var(--paper);
}}
.card {{ border: 1px solid var(--line); padding: 1rem; }}
.card ul, .versions {{ margin: 0.2rem 0 0; padding-left: 1.2rem; }}
.chain {{ list-style: none; padding: 0; margin: 0.5rem 0 1.5rem; }}
.chain li {{
  list-style: none;
  border-top: 1px solid var(--line);
  padding: 0.75rem 0;
}}
.seq {{ display: inline-block; min-width: 1.5rem; font-variant-numeric: tabular-nums; }}
.what {{ display: inline; }}
.meta, .hash {{
  display: block;
  color: var(--muted);
  overflow-wrap: anywhere;
}}
.hash {{ font: 0.9rem/1.4 ui-monospace, "Cascadia Code", "Segoe UI Mono", Menlo, Consolas, monospace; }}
.actions {{ display: flex; flex-direction: column; gap: 0.5rem; margin-top: 0.6rem; }}
button {{
  font: inherit;
  font-size: 1rem;
  min-height: 44px;
  padding: 0.55rem 0.9rem;
  width: 100%;
  background: var(--ink);
  color: var(--bg);
  border: 1px solid var(--ink);
  border-radius: 4px;
  cursor: pointer;
}}
button.ghost {{ background: transparent; color: var(--ink); }}
.foot {{ color: var(--muted); font-size: 0.95rem; }}
code {{ font: 0.95rem/1.4 ui-monospace, Menlo, Consolas, monospace; }}
@media (min-width: 720px) {{
  .actions {{ flex-direction: row; flex-wrap: wrap; }}
  button {{ width: auto; }}
}}
</style>
</head>
<body>
<a class="skip" href="#chain">Skip to the audit chain</a>
<main>
  <p class="eyebrow">OpenGxP · local demo</p>
  <h1>A hash-chained history of one controlled document.</h1>
  <p>Every create, edit, and signature is an audit row. A direct edit is refused. Remove the write-once trigger first, and verification fails.</p>
  <p class="status {status_class}" role="status">{_esc(status)}</p>
  {note}
  {record}
  <h2 id="chain">Audit chain</h2>
  <ol class="chain">{chain}</ol>
  <h2>Change the history</h2>
  <form method="post" action="/act">
    <input type="hidden" name="token" value="{_esc(token)}">
    <div class="actions">
      <button type="submit" name="action" value="edit">Edit a sealed row</button>
      <button type="submit" name="action" value="bypass">Remove the trigger, then edit</button>
      <button type="submit" class="ghost" name="action" value="reset">Reset</button>
    </div>
  </form>
  <p class="foot">Seeded password for Ada and Quinn: <code>{_esc(DEMO_PASSWORD)}</code>.
  This process holds no audit key, so someone who rewrote every hash and the anchor together could still pass verification.
  The page listens on localhost only. The record shape is inspired by regulated practice. It is not a compliance claim.</p>
</main>
</body>
</html>
"""


def _edit(system, username):
    with system._hold():
        try:
            cur = system.db.execute(
                "UPDATE audit_trail SET username=? WHERE seq=1", (username,))
        except sqlite3.IntegrityError:
            return "refused"
        if cur.rowcount != 1:
            return "refused"
        return "landed"


def _bypass(system):
    with system._hold():
        system.db.execute("DROP TRIGGER IF EXISTS audit_trail_no_update")
        cur = system.db.execute("UPDATE audit_trail SET username='mallory' WHERE seq=1")
        if cur.rowcount != 1:
            return "refused"
        return "broken"


class Demo:
    def __init__(self, system=None):
        self.system = system if system is not None else seed()
        self.token = secrets.token_urlsafe(16)
        self.gate = threading.Lock()

    def handler(self):
        demo = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                demo._get(self)

            def do_POST(self):
                demo._post(self)

            def log_message(self, fmt, *args):
                return

        return Handler

    def _send(self, handler, status, body, content_type="text/html; charset=utf-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        handler.send_response(status)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(data)))
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Referrer-Policy", "no-referrer")
        handler.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'",
        )
        for key, value in (extra or {}).items():
            handler.send_header(key, value)
        handler.end_headers()
        handler.wfile.write(data)

    def _get(self, handler):
        url = urlparse(handler.path)
        if url.path not in ("", "/"):
            self._send(handler, 404, "<!DOCTYPE html><title>Not found</title><p>Not found.</p>")
            return
        notice = parse_qs(url.query).get("notice", [None])[0]
        with self.gate:
            body = page(self.system, self.token, notice if notice in NOTICES else None)
        self._send(handler, 200, body)

    def _post(self, handler):
        url = urlparse(handler.path)
        try:
            length = int(handler.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if url.path != "/act" or length < 0 or length > MAX_BODY:
            self._send(handler, 400, "<!DOCTYPE html><title>Bad request</title><p>Bad request.</p>")
            return
        form = parse_qs(handler.rfile.read(length).decode("utf-8", "replace"))
        token = (form.get("token") or [""])[0]
        action = (form.get("action") or [""])[0]
        if not secrets.compare_digest(token, self.token):
            self._send(handler, 403, "<!DOCTYPE html><title>Forbidden</title><p>The form token did not match.</p>")
            return
        with self.gate:
            if action == "edit":
                notice = _edit(self.system, "mallory")
            elif action == "bypass":
                notice = _bypass(self.system)
            elif action == "reset":
                old = self.system
                self.system = seed()
                old.close()
                notice = None
            else:
                self._send(handler, 400, "<!DOCTYPE html><title>Bad request</title><p>Unknown action.</p>")
                return
        location = "/" if not notice else "/?notice=" + notice
        self._send(handler, 303, "", extra={"Location": location})


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    port = int(argv[0]) if argv else 8765
    demo = Demo()
    server = ThreadingHTTPServer(("127.0.0.1", port), demo.handler())
    print(f"OpenGxP demo on http://127.0.0.1:{server.server_address[1]}")
    try:
        server.serve_forever()
    finally:
        server.server_close()
        demo.system.close()


if __name__ == "__main__":
    main()
