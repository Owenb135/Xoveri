#!/usr/bin/env python3
import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parent
DATABASE_PATH = Path(os.environ.get("XOVERI_DB_PATH", ROOT / "data" / "submissions.sqlite3"))
_site_url = urlsplit(os.environ.get("SITE_ORIGIN", "https://owenb135.github.io").strip())
if (
    _site_url.scheme not in {"http", "https"}
    or not _site_url.hostname
    or _site_url.username is not None
    or _site_url.password is not None
    or _site_url.query
    or _site_url.fragment
):
    raise ValueError("SITE_ORIGIN must be an HTTP(S) site URL.")
SITE_ORIGIN = f"{_site_url.scheme}://{_site_url.netloc}"
PORT = int(os.environ.get("PORT", "8000"))
PAGE_SIZE = 100
LOGIN_WINDOW_SECONDS = 15 * 60
MAX_LOGIN_ATTEMPTS = 5

TIERS = {"starter", "core-gaming", "apex-pro", "workstation-custom"}
USE_CASES = {"Gaming", "Streaming", "Content creation", "Workstation", "General use"}
BUDGETS = {"Under $1,000", "$1,000–$1,500", "$1,500–$2,500", "$2,500+", "Help me decide"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS submissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tier TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  use_case TEXT NOT NULL,
  budget TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  archived_at TEXT
);
CREATE INDEX IF NOT EXISTS submissions_created_at_idx ON submissions(created_at DESC);
CREATE TABLE IF NOT EXISTS admin_login_attempts (
  source_hash TEXT NOT NULL,
  attempted_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS admin_login_attempts_source_time_idx
  ON admin_login_attempts(source_hash, attempted_at);
"""


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


@contextmanager
def database():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database():
    with database() as connection:
        connection.executescript(SCHEMA)
        columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(submissions)")
        }
        if "archived_at" not in columns:
            connection.execute("ALTER TABLE submissions ADD COLUMN archived_at TEXT")


def bounded_string(value, max_length, allow_empty=False):
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if allow_empty and not normalized:
        return ""
    if not normalized or len(normalized) > max_length:
        return None
    return normalized


def validate_submission(body):
    if not isinstance(body, dict):
        raise ApiError(400, "The request body must be an object.")

    tier = bounded_string(body.get("tier"), 40)
    name = bounded_string(body.get("name"), 120)
    email = bounded_string(body.get("email"), 254)
    use_case = bounded_string(body.get("use"), 40)
    budget = bounded_string(body.get("budget"), 40)
    notes = bounded_string(body.get("notes", ""), 3000, allow_empty=True)

    if tier not in TIERS:
        raise ApiError(400, "Choose a valid build tier.")
    if not name:
        raise ApiError(400, "Enter your name (up to 120 characters).")
    if not email or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise ApiError(400, "Enter a valid email address.")
    if use_case not in USE_CASES:
        raise ApiError(400, "Choose a valid primary use.")
    if budget not in BUDGETS:
        raise ApiError(400, "Choose a valid budget.")
    if notes is None:
        raise ApiError(400, "Notes must be 3,000 characters or fewer.")

    return tier, name, email, use_case, budget, notes


def auth_configuration():
    username = os.environ.get("ADMIN_USERNAME", "")
    passcode = os.environ.get("ADMIN_PASSCODE", "")
    session_secret = os.environ.get("ADMIN_SESSION_SECRET", "")
    if not username or len(passcode) < 16 or len(session_secret) < 32:
        return None
    return username, passcode, session_secret


def encode_base64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def decode_base64url(value):
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    return base64.b64decode(padded, altchars=b"-_", validate=True)


def create_session_token(username, secret):
    payload = encode_base64url(json.dumps(
        {"sub": username, "exp": int(time.time()) + 3600},
        separators=(",", ":")
    ).encode("utf-8"))
    signature = hmac.new(secret.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).digest()
    return f"{payload}.{encode_base64url(signature)}"


def verify_session_token(token, username, secret):
    try:
        payload_part, signature_part = token.split(".", 1)
        supplied_signature = decode_base64url(signature_part)
        expected_signature = hmac.new(
            secret.encode("utf-8"), payload_part.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(supplied_signature, expected_signature):
            return False

        payload = json.loads(decode_base64url(payload_part))
        expiration = payload.get("exp")
        return (
            payload.get("sub") == username
            and isinstance(expiration, int)
            and not isinstance(expiration, bool)
            and expiration > int(time.time())
        )
    except (ValueError, TypeError, UnicodeDecodeError, binascii.Error):
        return False


def token_matches(candidate, expected):
    candidate_hash = hashlib.sha256(candidate.encode("utf-8")).digest()
    expected_hash = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(candidate_hash, expected_hash)


class ApiHandler(BaseHTTPRequestHandler):
    server_version = "XoveriAPI"

    def do_OPTIONS(self):
        if not self._origin_is_allowed():
            return
        self.send_response(204)
        self._add_cors_headers()
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method):
        if not self._origin_is_allowed():
            return

        try:
            path = urlsplit(self.path)
            archive_match = re.fullmatch(
                r"/api/admin/submissions/([1-9]\d*)/archive", path.path
            )
            if method == "POST" and path.path == "/api/submissions":
                self._create_submission()
            elif method == "POST" and path.path == "/api/admin/login":
                self._login()
            elif method == "GET" and path.path == "/api/admin/submissions":
                self._list_submissions(path.query)
            elif method == "GET" and path.path == "/api/admin/archived-submissions":
                self._list_archived_submissions(path.query)
            elif method == "POST" and archive_match:
                self._archive_submission(archive_match.group(1))
            else:
                self._send_json(404, {"error": "Not found."})
        except ApiError as error:
            self._send_json(error.status, {"error": error.message})
        except Exception:
            logging.exception("Request processing failed.")
            self._send_json(500, {"error": "The service encountered an internal error."})

    def _origin_is_allowed(self):
        origin = self.headers.get("Origin")
        if origin is None or origin == SITE_ORIGIN:
            return True
        self._send_json(403, {"error": "Origin not allowed."}, allow_cors=False)
        return False

    def _add_cors_headers(self):
        if self.headers.get("Origin") == SITE_ORIGIN:
            self.send_header("Access-Control-Allow-Origin", SITE_ORIGIN)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Vary", "Origin")
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, status, payload, allow_cors=True):
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self._add_cors_headers() if allow_cors else self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _read_json(self):
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise ApiError(415, "Send the request as JSON.")

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ApiError(400, "The content length is invalid.") from error

        if content_length <= 0:
            raise ApiError(400, "The request body is empty.")
        if content_length > 12000:
            raise ApiError(413, "The request is too large.")

        try:
            return json.loads(self.rfile.read(content_length))
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ApiError(400, "Send a valid JSON request.") from error

    def _create_submission(self):
        values = validate_submission(self._read_json())
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with database() as connection:
            connection.execute(
                """INSERT INTO submissions
                   (tier, name, email, use_case, budget, notes, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (*values, created_at)
            )
        self._send_json(201, {"ok": True})

    def _login_source_hash(self, secret):
        forwarded_for = self.headers.get("X-Forwarded-For", "")
        source = forwarded_for.split(",")[-1].strip() if forwarded_for else self.client_address[0]
        return hmac.new(secret.encode("utf-8"), source.encode("utf-8"), hashlib.sha256).hexdigest()

    def _login_is_rate_limited(self, source_hash):
        now = int(time.time())
        with database() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "DELETE FROM admin_login_attempts WHERE attempted_at < ?",
                (now - LOGIN_WINDOW_SECONDS,)
            )
            count = connection.execute(
                """SELECT COUNT(*) FROM admin_login_attempts
                   WHERE source_hash = ? AND attempted_at > ?""",
                (source_hash, now - LOGIN_WINDOW_SECONDS)
            ).fetchone()[0]
            if count >= MAX_LOGIN_ATTEMPTS:
                return True
            connection.execute(
                "INSERT INTO admin_login_attempts (source_hash, attempted_at) VALUES (?, ?)",
                (source_hash, now)
            )
        return False

    def _login(self):
        config = auth_configuration()
        if config is None:
            raise ApiError(503, "Admin authentication is not configured.")
        username, passcode, session_secret = config
        source_hash = self._login_source_hash(session_secret)
        if self._login_is_rate_limited(source_hash):
            raise ApiError(429, "Too many login attempts. Try again in 15 minutes.")

        body = self._read_json()
        if (
            not isinstance(body, dict)
            or not isinstance(body.get("username"), str)
            or len(body["username"]) > 120
            or not isinstance(body.get("passcode"), str)
            or len(body["passcode"]) > 256
        ):
            raise ApiError(400, "Enter a username and passcode.")

        if not token_matches(body["username"], username) or not token_matches(body["passcode"], passcode):
            raise ApiError(401, "Invalid username or passcode.")

        with database() as connection:
            connection.execute("DELETE FROM admin_login_attempts WHERE source_hash = ?", (source_hash,))
        self._send_json(200, {
            "token": create_session_token(username, session_secret),
            "expiresIn": 3600
        })

    def _require_admin(self):
        config = auth_configuration()
        if config is None:
            raise ApiError(503, "Admin authentication is not configured.")
        username, _, session_secret = config
        authorization = self.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            raise ApiError(401, "Sign in to view submissions.")
        token = authorization[7:].strip()
        if not verify_session_token(token, username, session_secret):
            raise ApiError(401, "Sign in to view submissions.")

    def _list_submissions(self, query_string):
        self._require_admin()
        query = parse_qs(query_string, keep_blank_values=True)
        cursors = query.get("before", [])
        if len(cursors) > 1:
            raise ApiError(400, "The pagination cursor is invalid.")

        before = None
        if cursors:
            raw_cursor = cursors[0]
            if not re.fullmatch(r"[1-9]\d*", raw_cursor):
                raise ApiError(400, "The pagination cursor is invalid.")
            before = int(raw_cursor)
            if before > 9223372036854775807:
                raise ApiError(400, "The pagination cursor is invalid.")

        with database() as connection:
            if before is None:
                rows = connection.execute(
                    """SELECT id, tier, name, email, use_case, budget, notes, created_at
                       FROM submissions WHERE archived_at IS NULL
                       ORDER BY id DESC LIMIT ?""",
                    (PAGE_SIZE + 1,)
                ).fetchall()
            else:
                rows = connection.execute(
                    """SELECT id, tier, name, email, use_case, budget, notes, created_at
                       FROM submissions WHERE archived_at IS NULL AND id < ?
                       ORDER BY id DESC LIMIT ?""",
                    (before, PAGE_SIZE + 1)
                ).fetchall()

        has_more = len(rows) > PAGE_SIZE
        submissions = [dict(row) for row in rows[:PAGE_SIZE]]
        next_cursor = submissions[-1]["id"] if has_more else None
        self._send_json(200, {"submissions": submissions, "nextCursor": next_cursor})

    def _list_archived_submissions(self, query_string):
        self._require_admin()
        query = parse_qs(query_string, keep_blank_values=True)
        cursors = query.get("before", [])
        if len(cursors) > 1:
            raise ApiError(400, "The pagination cursor is invalid.")

        before = None
        if cursors:
            raw_cursor = cursors[0]
            if not re.fullmatch(r"[1-9]\d*", raw_cursor):
                raise ApiError(400, "The pagination cursor is invalid.")
            before = int(raw_cursor)
            if before > 9223372036854775807:
                raise ApiError(400, "The pagination cursor is invalid.")

        with database() as connection:
            if before is None:
                rows = connection.execute(
                    """SELECT id, tier, name, email, use_case, budget, notes, created_at, archived_at
                       FROM submissions WHERE archived_at IS NOT NULL
                       ORDER BY id DESC LIMIT ?""",
                    (PAGE_SIZE + 1,)
                ).fetchall()
            else:
                rows = connection.execute(
                    """SELECT id, tier, name, email, use_case, budget, notes, created_at, archived_at
                       FROM submissions WHERE archived_at IS NOT NULL AND id < ?
                       ORDER BY id DESC LIMIT ?""",
                    (before, PAGE_SIZE + 1)
                ).fetchall()

        has_more = len(rows) > PAGE_SIZE
        submissions = [dict(row) for row in rows[:PAGE_SIZE]]
        next_cursor = submissions[-1]["id"] if has_more else None
        self._send_json(200, {"submissions": submissions, "nextCursor": next_cursor})

    def _archive_submission(self, raw_submission_id):
        self._require_admin()
        if not re.fullmatch(r"[1-9]\d*", raw_submission_id):
            raise ApiError(400, "The submission ID is invalid.")

        submission_id = int(raw_submission_id)
        if submission_id > 9223372036854775807:
            raise ApiError(400, "The submission ID is invalid.")

        archived_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with database() as connection:
            result = connection.execute(
                """UPDATE submissions
                   SET archived_at = COALESCE(archived_at, ?)
                   WHERE id = ?""",
                (archived_at, submission_id)
            )
            if result.rowcount == 0:
                raise ApiError(404, "The submission was not found.")
        self._send_json(200, {"ok": True})


def main():
    if not 1 <= PORT <= 65535:
        raise ValueError("PORT must be between 1 and 65535.")
    if auth_configuration() is None:
        raise SystemExit(
            "Set ADMIN_USERNAME, a passcode of at least 16 characters, "
            "and an ADMIN_SESSION_SECRET of at least 32 characters."
        )

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    initialize_database()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), ApiHandler)
    logging.info("Xoveri API listening on http://127.0.0.1:%s", PORT)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logging.info("Stopping Xoveri API.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
