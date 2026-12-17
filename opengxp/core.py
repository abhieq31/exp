"""Shared kernel for the OpenGxP modules.

The controls below are inspired by record-keeping practices described in
21 CFR Part 11 and EU GMP Annex 11. They are not an implementation of those
regulations and they are not a compliance claim. See THREAT_MODEL.md.

- unique users, salted PBKDF2 passwords, lockout after repeated failures
- append-only audit trail (SQLite triggers) with a hash chain and a parallel anchor
- immutable version snapshot on every change; updates require a reason
- electronic signatures re-check the password and are stored against the signed version
- workflow transitions check state, role, and optional separation of duties
"""
import datetime
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Optional

MAX_FAILED_LOGINS = 3
PBKDF2_ROUNDS = 200_000
GENESIS = "0" * 64
_USERNAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
_ROLE = re.compile(r"[A-Za-z0-9_-]+")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, full_name TEXT NOT NULL, roles TEXT NOT NULL,
  salt BLOB NOT NULL, pw_hash BLOB NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, failed_attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS counters(prefix TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS records(
  id TEXT PRIMARY KEY, module TEXT NOT NULL, rtype TEXT NOT NULL, number TEXT UNIQUE NOT NULL,
  state TEXT NOT NULL, version INTEGER NOT NULL, data TEXT NOT NULL,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS record_versions(
  record_id TEXT NOT NULL, version INTEGER NOT NULL, state TEXT NOT NULL, data TEXT NOT NULL,
  saved_by TEXT NOT NULL, saved_at TEXT NOT NULL, PRIMARY KEY(record_id, version));
CREATE TABLE IF NOT EXISTS links(
  src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(src, dst, kind));
CREATE TABLE IF NOT EXISTS signatures(
  id INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT NOT NULL, version INTEGER NOT NULL,
  username TEXT NOT NULL, full_name TEXT NOT NULL, meaning TEXT NOT NULL,
  signed_at TEXT NOT NULL, content_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_trail(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, username TEXT NOT NULL,
  action TEXT NOT NULL, record_id TEXT, detail TEXT NOT NULL, reason TEXT,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_anchor(
  seq INTEGER PRIMARY KEY, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_records_type_state ON records(rtype, state);
CREATE INDEX IF NOT EXISTS idx_audit_record ON audit_trail(record_id);
CREATE INDEX IF NOT EXISTS idx_links_src ON links(src);
CREATE INDEX IF NOT EXISTS idx_links_dst ON links(dst);
CREATE INDEX IF NOT EXISTS idx_signatures_record ON signatures(record_id);
CREATE INDEX IF NOT EXISTS idx_versions_record ON record_versions(record_id);
"""

# Evidence tables are write-once: the database itself refuses edits and deletes.
# meta is included so the one-time anchor seal cannot be cleared by an UPDATE/DELETE.
for _table in ("audit_trail", "signatures", "record_versions", "audit_anchor", "meta"):
    for _op in ("UPDATE", "DELETE"):
        SCHEMA += (
            f"CREATE TRIGGER IF NOT EXISTS {_table}_no_{_op.lower()} BEFORE {_op} ON {_table} "
            f"BEGIN SELECT RAISE(ABORT, '{_table} is append-only'); END;\n"
        )

SCHEMA += f"""
CREATE TRIGGER IF NOT EXISTS audit_trail_prev BEFORE INSERT ON audit_trail
WHEN NEW.prev_hash IS NOT COALESCE(
  (SELECT hash FROM audit_trail ORDER BY seq DESC LIMIT 1), '{GENESIS}')
BEGIN
  SELECT RAISE(ABORT, 'audit prev_hash does not match the chain tip');
END;
CREATE TRIGGER IF NOT EXISTS audit_anchor_match BEFORE INSERT ON audit_anchor
WHEN (SELECT hash FROM audit_trail WHERE seq = NEW.seq) IS NOT NEW.hash
BEGIN
  SELECT RAISE(ABORT, 'audit anchor does not match the audit row');
END;
"""


class GxPError(Exception):
    """A business rule refused the operation."""


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds")


def canonical(obj):
    """Stable JSON. Rejects NaN and values JSON cannot represent."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise GxPError("data must be finite JSON values (objects, arrays, strings, numbers, booleans, null)") from exc


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _call_guard(guard, system, rec, user):
    """Guards are ``(system, record)`` or ``(system, record, user)``."""
    code = getattr(guard, "__code__", None)
    if code is not None and code.co_argcount < 3 and not (code.co_flags & 0x04):
        return guard(system, rec)
    return guard(system, rec, user)


def _normalize_audit_key(audit_key):
    if audit_key is None:
        return None
    if isinstance(audit_key, str):
        audit_key = audit_key.encode()
    if isinstance(audit_key, bytearray):
        audit_key = bytes(audit_key)
    if not isinstance(audit_key, bytes) or len(audit_key) < 16:
        raise GxPError("audit_key must be at least 16 bytes and is not stored in the database")
    return audit_key


def _audit_name(username):
    cleaned = "".join(ch for ch in username if ch.isprintable())[:64]
    return cleaned or "(blank)"


def _signature_agrees(event, signature):
    detail = event["detail"] if isinstance(event["detail"], dict) else {}
    return (
        event["username"] == signature["username"]
        and detail.get("full_name") == signature["full_name"]
        and detail.get("meaning") == signature["meaning"]
        and detail.get("version") == signature["version"]
        and detail.get("content_hash") == signature["content_hash"]
        and detail.get("signed_at") == signature["signed_at"]
    )


@dataclass
class Transition:
    name: str
    src: tuple
    dst: str
    roles: tuple
    signature: Optional[str] = None      # signature meaning, e.g. "Approved by QA"; None = no e-sig
    separation_of_duties: bool = False   # signer must not be the record author
    guard: Optional[Callable] = None     # guard(system, record) -> error message or None
    requires_reason: bool = False


@dataclass
class RecordType:
    module: str
    rtype: str
    prefix: str
    initial: str
    transitions: list
    editable_states: tuple = ()
    required: tuple = ()
    create_roles: tuple = ()
    on_enter: dict = field(default_factory=dict)  # state -> hook(system, user, record)


class GxP:
    def __init__(self, path=":memory:", audit_key=None):
        self._audit_key = _normalize_audit_key(audit_key)
        self._lock = threading.RLock()
        self._local = threading.local()
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript(SCHEMA)
        self._dummy_salt = os.urandom(16)
        self.types = {}
        self._ensure_anchors()

    def close(self):
        with self._hold():
            self.db.close()

    # ---------- locking ----------
    def _acquire(self):
        self._lock.acquire()
        self._local.depth = getattr(self._local, "depth", 0) + 1

    def _release(self):
        self._local.depth -= 1
        self._lock.release()

    @contextmanager
    def _hold(self):
        self._acquire()
        try:
            yield
        finally:
            self._release()

    def _exec(self, sql, params=()):
        if getattr(self._local, "depth", 0) < 1:
            raise RuntimeError("kernel database access without its lock")
        return self.db.execute(sql, params)

    def _tx(self):
        return _Transaction(self)

    def _ensure_anchors(self):
        """Seal an older database once. A later open does not reseal a stripped anchor."""
        with self._tx():
            flag = self._exec("SELECT value FROM meta WHERE key='anchors'").fetchone()
            if flag is not None:
                return
            for row in self._exec("SELECT seq, hash FROM audit_trail ORDER BY seq"):
                self._exec("INSERT INTO audit_anchor(seq, hash) VALUES (?, ?)", (row["seq"], row["hash"]))
            self._exec("INSERT INTO meta(key, value) VALUES ('anchors', '1')")

    # ---------- infrastructure ----------
    def register(self, rt: RecordType):
        self.types[rt.rtype] = rt

    def _chain_digest(self, prev, ts, username, action, record_id, detail, reason):
        payload = canonical([prev, ts, username, action, record_id, detail, reason])
        if self._audit_key is None:
            return sha256(payload)
        return hmac.new(self._audit_key, payload.encode(), hashlib.sha256).hexdigest()

    def _audit(self, username, action, record_id, detail, reason=None):
        if not self.db.in_transaction:
            raise RuntimeError("audit writes must run inside a transaction")
        # A missing or wrong audit key must not append a digest the real key can never accept.
        if not self._verify_unlocked()[0]:
            raise GxPError("audit chain does not verify; refusing to append")
        last = self._exec("SELECT hash FROM audit_trail ORDER BY seq DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else GENESIS
        ts = now()
        detail_json = canonical(detail)
        digest = self._chain_digest(prev, ts, username, action, record_id, detail_json, reason)
        cur = self._exec(
            "INSERT INTO audit_trail(ts, username, action, record_id, detail, reason, prev_hash, hash)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (ts, username, action, record_id, detail_json, reason, prev, digest),
        )
        self._exec("INSERT INTO audit_anchor(seq, hash) VALUES (?, ?)", (cur.lastrowid, digest))

    def verify_audit_chain(self):
        """Recompute the hash chain and the anchor. Returns (ok, first_bad_seq)."""
        with self._hold():
            return self._verify_unlocked()

    def _verify_unlocked(self):
        rows = self._exec("SELECT * FROM audit_trail ORDER BY seq").fetchall()
        anchors = {row["seq"]: row["hash"] for row in self._exec("SELECT seq, hash FROM audit_anchor")}
        prev = GENESIS
        expected = 1
        seen = set()
        for row in rows:
            seq = row["seq"]
            if seq != expected:
                return False, seq
            digest = self._chain_digest(
                prev, row["ts"], row["username"], row["action"], row["record_id"], row["detail"], row["reason"])
            if row["prev_hash"] != prev or row["hash"] != digest or anchors.get(seq) != row["hash"]:
                return False, seq
            prev = row["hash"]
            seen.add(seq)
            expected += 1
        extra = sorted(set(anchors) - seen)
        if extra:
            return False, extra[0]
        return True, None

    def audit(self, record_id=None):
        with self._hold():
            return self._audit_rows(record_id)

    def _audit_rows(self, record_id=None):
        if record_id:
            rows = self._exec("SELECT * FROM audit_trail WHERE record_id=? ORDER BY seq", (record_id,))
        else:
            rows = self._exec("SELECT * FROM audit_trail ORDER BY seq")
        return [dict(row, detail=json.loads(row["detail"])) for row in rows]

    # ---------- users & authentication ----------
    def create_user(self, username, full_name, roles, password, actor="system"):
        if not isinstance(username, str) or not _USERNAME.fullmatch(username):
            raise GxPError("username must be 1-64 characters: letters, digits, dot, underscore, hyphen")
        if not isinstance(full_name, str) or not full_name.strip():
            raise GxPError("full name is required")
        roles = list(roles)
        if not roles or any(not isinstance(role, str) or not _ROLE.fullmatch(role) for role in roles):
            raise GxPError("each role must be letters, digits, underscore, or hyphen")
        if not isinstance(password, str) or len(password) < 8:
            raise GxPError("password must be at least 8 characters")
        if len(password) > 1024:
            raise GxPError("password must be at most 1024 characters")
        salt = os.urandom(16)
        pw_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
        with self._tx():
            try:
                self._exec(
                    "INSERT INTO users(username, full_name, roles, salt, pw_hash) VALUES (?,?,?,?,?)",
                    (username, full_name, ",".join(roles), salt, pw_hash),
                )
            except sqlite3.IntegrityError:
                raise GxPError(f"user {username} already exists") from None
            self._audit(actor, "user.create", None, {"username": username, "roles": list(roles)})

    def authenticate(self, username, password):
        """Verify credentials. Locks the account after MAX_FAILED_LOGINS consecutive failures."""
        if (not isinstance(username, str) or not isinstance(password, str)
                or len(username) > 256 or len(password) > 1024):
            with self._tx():
                self._audit("(rejected)", "auth.fail", None, {"why": "malformed"})
            raise GxPError("invalid credentials")
        with self._hold():
            row = self._exec("SELECT salt FROM users WHERE username=?", (username,)).fetchone()
            salt = row["salt"] if row else self._dummy_salt
        attempt = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
        # Raise only after the transaction commits, or the lockout counter rolls back with the error.
        failure = None
        with self._tx():
            row = self._exec("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            if row is None:
                self._audit(_audit_name(username), "auth.fail", None, {"why": "unknown user"})
                failure = "invalid credentials"
            elif not row["active"]:
                self._audit(row["username"], "auth.locked", None, {})
                failure = "account locked"
            elif not hmac.compare_digest(attempt, row["pw_hash"]):
                failed = row["failed_attempts"] + 1
                locked = failed >= MAX_FAILED_LOGINS
                self._exec(
                    "UPDATE users SET failed_attempts=?, active=? WHERE username=?",
                    (failed, 0 if locked else 1, username),
                )
                self._audit(username, "auth.lock" if locked else "auth.fail", None, {"failed": failed})
                failure = "invalid credentials"
            else:
                self._exec("UPDATE users SET failed_attempts=0 WHERE username=?", (username,))
        if failure:
            raise GxPError(failure)
        return self.user(username)

    def unlock_user(self, username, actor="system"):
        with self._tx():
            row = self._exec("SELECT username FROM users WHERE username=?", (username,)).fetchone()
            if row is None:
                raise GxPError(f"unknown user {username}")
            self._exec(
                "UPDATE users SET active=1, failed_attempts=0 WHERE username=?", (username,))
            self._audit(actor, "user.unlock", None, {"username": username})

    def user(self, username):
        with self._hold():
            row = self._exec(
                "SELECT username, full_name, roles, active FROM users WHERE username=?",
                (username,),
            ).fetchone()
        if row is None:
            raise GxPError(f"unknown user {username}")
        return {
            "username": row["username"],
            "full_name": row["full_name"],
            "roles": {role for role in row["roles"].split(",") if role},
            "active": bool(row["active"]),
        }

    def _require_role(self, user, roles):
        if roles and not (user["roles"] & set(roles)) and "admin" not in user["roles"]:
            raise GxPError(f"{user['username']} lacks role {'/'.join(roles)}")

    # ---------- records ----------
    def _next_number(self, prefix):
        self._exec("INSERT OR IGNORE INTO counters VALUES (?, 0)", (prefix,))
        self._exec("UPDATE counters SET n = n + 1 WHERE prefix=?", (prefix,))
        n = self._exec("SELECT n FROM counters WHERE prefix=?", (prefix,)).fetchone()["n"]
        return f"{prefix}-{n:05d}"

    def _snapshot(self, rid, version, state, data, username, ts):
        self._exec(
            "INSERT INTO record_versions VALUES (?,?,?,?,?,?)",
            (rid, version, state, canonical(data), username, ts),
        )

    def create(self, user, rtype, data):
        rt = self.types[rtype]
        self._require_role(user, rt.create_roles)
        missing = [name for name in rt.required if data.get(name) in (None, "", [])]
        if missing:
            raise GxPError(f"missing required fields: {', '.join(missing)}")
        canonical(data)  # reject values that cannot be stored before opening a transaction
        rid, ts = str(uuid.uuid4()), now()
        with self._tx():
            number = self._next_number(rt.prefix)
            self._exec(
                "INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?)",
                (rid, rt.module, rtype, number, rt.initial, 1, canonical(data), user["username"], ts, ts),
            )
            self._snapshot(rid, 1, rt.initial, data, user["username"], ts)
            self._audit(user["username"], "record.create", rid, {"number": number, "data": data})
        return self.get(rid)

    def _row_dict(self, row):
        return dict(row, data=json.loads(row["data"]))

    def get(self, rid):
        with self._hold():
            return self._get_unlocked(rid)

    def _get_unlocked(self, rid):
        row = self._exec("SELECT * FROM records WHERE id=? OR number=?", (rid, rid)).fetchone()
        if row is None:
            raise GxPError(f"no record {rid}")
        return self._row_dict(row)

    def find(self, rtype=None, state=None):
        with self._hold():
            sql, args = "SELECT * FROM records WHERE 1=1", []
            if rtype:
                sql += " AND rtype=?"
                args.append(rtype)
            if state:
                sql += " AND state=?"
                args.append(state)
            return [self._row_dict(row) for row in self._exec(sql + " ORDER BY number", args)]

    def versions(self, rid):
        with self._hold():
            rec_id = self._get_unlocked(rid)["id"]
            rows = self._exec(
                "SELECT * FROM record_versions WHERE record_id=? ORDER BY version", (rec_id,))
            return [dict(row, data=json.loads(row["data"])) for row in rows]

    def update(self, user, rid, changes, reason, _system=False):
        """Change record data. A reason is mandatory; the old value survives in record_versions."""
        rec = self.get(rid)
        rt = self.types[rec["rtype"]]
        if not _system:
            if rec["state"] not in rt.editable_states:
                raise GxPError(f"{rec['number']} is not editable in state '{rec['state']}'")
            if not reason:
                raise GxPError("a reason for change is required")
        data = {**rec["data"], **changes}
        canonical(data)
        self._write(
            user, rec, rec["state"], data, "record.update",
            {"changes": changes, "old": {key: rec["data"].get(key) for key in changes}}, reason)
        return self.get(rec["id"])

    def _write(self, user, rec, state, data, action, detail, reason):
        version, ts = rec["version"] + 1, now()
        with self._tx():
            cur = self._exec(
                "UPDATE records SET state=?, version=?, data=?, updated_at=? WHERE id=? AND version=?",
                (state, version, canonical(data), ts, rec["id"], rec["version"]),
            )
            if cur.rowcount != 1:
                raise GxPError("record was changed concurrently; reload and retry")
            self._snapshot(rec["id"], version, state, data, user["username"], ts)
            self._audit(user["username"], action, rec["id"], detail, reason)

    # ---------- workflow & e-signatures ----------
    def available_transitions(self, rid, user=None):
        rec = self.get(rid)
        names = []
        for transition in self.types[rec["rtype"]].transitions:
            if rec["state"] not in transition.src:
                continue
            if user is not None and transition.roles and not (user["roles"] & set(transition.roles)) \
                    and "admin" not in user["roles"]:
                continue
            names.append(transition.name)
        return names

    def transition(self, user, rid, name, password=None, reason=None, _authenticated=False):
        rec = self.get(rid)
        rt = self.types[rec["rtype"]]
        transition = next((item for item in rt.transitions if item.name == name), None)
        if transition is None:
            raise GxPError(f"unknown transition '{name}' for {rec['rtype']}")
        if rec["state"] not in transition.src:
            raise GxPError(f"cannot '{name}' {rec['number']} from state '{rec['state']}'")
        self._require_role(user, transition.roles)
        if transition.requires_reason and not reason:
            raise GxPError(f"'{name}' requires a reason")
        if transition.separation_of_duties and user["username"] == rec["created_by"]:
            raise GxPError("separation of duties: the author cannot perform this step")
        if transition.guard:
            problem = _call_guard(transition.guard, self, rec, user)
            if problem:
                raise GxPError(problem)
        # Authenticate outside the business transaction so a failed attempt still counts.
        if transition.signature and not _authenticated:
            self._reauthenticate(user, password)
        elif transition.signature and not password:
            raise GxPError("electronic signature requires password re-entry")
        with self._tx():
            rec = self._get_unlocked(rid)
            if rec["state"] not in transition.src:
                raise GxPError(f"cannot '{name}' {rec['number']} from state '{rec['state']}'")
            if transition.guard:
                problem = _call_guard(transition.guard, self, rec, user)
                if problem:
                    raise GxPError(problem)
            self._apply_transition(user, rec, rt, transition, name, reason)
        return self.get(rid)

    def _apply_transition(self, user, rec, rt, transition, name, reason):
        self._write(
            user, rec, transition.dst, rec["data"], "record.transition",
            {"transition": name, "from": rec["state"], "to": transition.dst}, reason)
        signed = self._get_unlocked(rec["id"])
        if transition.signature:
            self._record_signature(user, signed, transition.signature)
        hook = rt.on_enter.get(transition.dst)
        if hook:
            hook(self, user, signed)

    def sign(self, user, rec, meaning, password):
        """Re-authenticate, then bind name, time, and meaning to the current version."""
        self._reauthenticate(user, password)
        self._record_signature(user, rec, meaning)

    def _reauthenticate(self, user, password):
        if not password:
            raise GxPError("electronic signature requires password re-entry")
        return self.authenticate(user["username"], password)

    def _record_signature(self, user, rec, meaning):
        signer = self.user(user["username"])
        content_hash = sha256(canonical([rec["id"], rec["version"], rec["state"], rec["data"]]))
        ts = now()
        with self._tx():
            self._exec(
                "INSERT INTO signatures(record_id, version, username, full_name, meaning, signed_at, content_hash)"
                " VALUES (?,?,?,?,?,?,?)",
                (rec["id"], rec["version"], signer["username"], signer["full_name"], meaning, ts, content_hash),
            )
            self._audit(
                signer["username"], "esign", rec["id"],
                {
                    "meaning": meaning,
                    "version": rec["version"],
                    "content_hash": content_hash,
                    "full_name": signer["full_name"],
                    "signed_at": ts,
                })

    def signatures(self, rid):
        with self._hold():
            rec_id = self._get_unlocked(rid)["id"]
            return [dict(row) for row in self._exec(
                "SELECT * FROM signatures WHERE record_id=? ORDER BY id", (rec_id,))]

    def verify_signatures(self, rid):
        """Each signature row and each esign event must match, including name and time."""
        with self._hold():
            ok, _bad = self._verify_unlocked()
            if not ok:
                return False
            rec_id = self._get_unlocked(rid)["id"]
            snaps = {
                row["version"]: dict(row, data=json.loads(row["data"]))
                for row in self._exec(
                    "SELECT * FROM record_versions WHERE record_id=? ORDER BY version", (rec_id,))
            }
            events = [event for event in self._audit_rows(rec_id) if event["action"] == "esign"]
            pending = []
            for signature in self._exec("SELECT * FROM signatures WHERE record_id=? ORDER BY id", (rec_id,)):
                signature = dict(signature)
                snap = snaps.get(signature["version"])
                if snap is None:
                    return False
                expected = sha256(canonical([rec_id, signature["version"], snap["state"], snap["data"]]))
                if expected != signature["content_hash"]:
                    return False
                pending.append(signature)
            for event in events:
                index = next((i for i, signature in enumerate(pending) if _signature_agrees(event, signature)), None)
                if index is None:
                    return False
                del pending[index]
            return not pending

    # ---------- relationships ----------
    def link(self, user, src, dst, kind):
        with self._tx():
            self._exec("INSERT OR IGNORE INTO links VALUES (?,?,?)", (src, dst, kind))
            self._audit(user["username"], "record.link", src, {"dst": dst, "kind": kind})

    def linked(self, rid, kind=None, reverse=False):
        with self._hold():
            col, other = ("src", "dst") if reverse else ("dst", "src")
            sql = (
                f"SELECT records.* FROM records JOIN links ON records.id = links.{col} "
                f"WHERE links.{other}=?"
            )
            args = [rid]
            if kind:
                sql += " AND links.kind=?"
                args.append(kind)
            sql += " ORDER BY records.number"
            return [self._row_dict(row) for row in self._exec(sql, args)]


class _Transaction:
    """Re-entrant BEGIN/COMMIT so nested kernel calls share one atomic transaction.

    The lock is held for the whole transaction so two threads cannot interleave
    hash-chain reads and inserts on the shared connection.
    """

    def __init__(self, gxp):
        self.gxp = gxp
        self.outer = False
        self.acquired = False

    def __enter__(self):
        self.gxp._acquire()
        self.acquired = True
        try:
            if not self.gxp.db.in_transaction:
                self.gxp.db.execute("BEGIN IMMEDIATE")
                self.outer = True
        except BaseException:
            self.gxp._release()
            self.acquired = False
            raise
        return self

    def __exit__(self, exc_type, *_args):
        try:
            if self.outer:
                self.gxp.db.execute("ROLLBACK" if exc_type else "COMMIT")
        finally:
            if self.acquired:
                self.gxp._release()
                self.acquired = False
        return False
