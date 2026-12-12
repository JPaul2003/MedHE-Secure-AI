#!/usr/bin/env python3
import argparse
import base64
import binascii
import csv
import getpass
import hashlib
import hmac
import http.cookies
import ipaddress
import io
import json
import math
import mimetypes
import os
import re
import secrets
import sqlite3
import ssl
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

from cryptography.fernet import Fernet, InvalidToken


ROOT = Path(__file__).resolve().parents[1]
WEB_ROOT = ROOT / "web"
DATA_ROOT = Path(os.environ.get("MEDHE_DATA_DIR", ROOT / "data")).resolve()
DATABASE_PATH = Path(os.environ.get("MEDHE_DB_PATH", DATA_ROOT / "auth.sqlite3")).resolve()
PASSWORD_ITERATIONS = 600_000
PASSWORD_MIN_LENGTH = 12
SESSION_TTL_SECONDS = 8 * 60 * 60
LOCKOUT_THRESHOLD = 5
LOCKOUT_SECONDS = 15 * 60
MAX_REQUEST_BYTES = 16 * 1024
MAX_HE_REQUEST_BYTES = 48 * 1024 * 1024
MAX_HE_PART_BYTES = 8 * 1024 * 1024
MAX_HE_EVALUATION_KEY_BYTES = 2 * MAX_HE_PART_BYTES + 16
MAX_HE_WIRE_BYTES = MAX_HE_EVALUATION_KEY_BYTES + MAX_HE_PART_BYTES + 20
MAX_MODEL_CONFIG_BYTES = 1024 * 1024
MODEL_NUMBER_PATTERN = re.compile(
    r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\Z"
)
HE_SERVER_PATH = Path(
    os.environ.get("MEDHE_HE_SERVER", ROOT / "build" / "medhe_he_server")
).resolve()
HE_MODEL_CONFIG_PATH = (
    Path(os.environ["MEDHE_MODEL_CONFIG"]).resolve()
    if os.environ.get("MEDHE_MODEL_CONFIG")
    else None
)
ROLES = {
    "admin": "Administrateur",
    "doctor": "Médecin",
    "researcher": "Chercheur",
    "client": "Client",
    "auditor": "Auditeur",
}
PAGE_ROLE_ACCESS = {
    "dashboard.html": set(ROLES),
    "users.html": {"admin", "auditor"},
    "patients.html": {"admin", "doctor", "researcher", "client"},
    "security.html": set(ROLES),
    "reports.html": {"admin", "auditor"},
    "results.html": {"admin", "researcher"},
    "inference.html": {"admin", "doctor", "researcher", "client"},
}
EMAIL_PATTERN = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
DUMMY_SALT = b"MedHE-Secure-AI-dummy-salt"
DUMMY_HASH = hashlib.pbkdf2_hmac(
    "sha256", b"not-a-real-password", DUMMY_SALT, PASSWORD_ITERATIONS
)


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class TwoFactorStorageError(Exception):
    pass


@contextmanager
def database(path=DATABASE_PATH):
    parent_existed = path.parent.exists()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix" and not parent_existed:
        path.parent.chmod(0o700)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database(path=DATABASE_PATH):
    with database(path) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN
                    ('admin', 'doctor', 'researcher', 'client', 'auditor')),
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                password_iterations INTEGER NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
                must_change_password INTEGER NOT NULL DEFAULT 0
                    CHECK (must_change_password IN (0, 1)),
                totp_secret BLOB,
                totp_pending_secret BLOB,
                created_at INTEGER NOT NULL,
                last_login_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                csrf_token TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
            CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
            CREATE TABLE IF NOT EXISTS login_attempts (
                email TEXT PRIMARY KEY,
                failures INTEGER NOT NULL,
                locked_until INTEGER
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY,
                user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                actor_email TEXT NOT NULL,
                action TEXT NOT NULL,
                target_email TEXT,
                success INTEGER NOT NULL CHECK (success IN (0, 1)),
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audit_created ON audit_log(created_at);
            CREATE TABLE IF NOT EXISTS patients (
                pseudonym TEXT PRIMARY KEY,
                owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS patients_owner ON patients(owner_user_id);
            CREATE TABLE IF NOT EXISTS patient_analyses (
                id INTEGER PRIMARY KEY,
                pseudonym TEXT NOT NULL REFERENCES patients(pseudonym) ON DELETE CASCADE,
                created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                encrypted_input BLOB NOT NULL,
                encrypted_result BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS patient_analyses_patient
                ON patient_analyses(pseudonym, created_at);
            """
        )
        user_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(users)")
        }
        for column in ("totp_secret", "totp_pending_secret"):
            if column not in user_columns:
                connection.execute(f"ALTER TABLE users ADD COLUMN {column} BLOB")
    if path.exists() and os.name == "posix":
        path.chmod(0o600)


def normalize_email(value):
    if not isinstance(value, str):
        raise ApiError(400, "invalid_email", "Adresse courriel invalide.")
    email = value.strip().casefold()
    if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
        raise ApiError(400, "invalid_email", "Adresse courriel invalide.")
    return email


def validate_password(value):
    if not isinstance(value, str) or not PASSWORD_MIN_LENGTH <= len(value) <= 256:
        raise ApiError(
            400,
            "weak_password",
            f"Le mot de passe doit contenir entre {PASSWORD_MIN_LENGTH} et 256 caractères.",
        )
    if not value.strip():
        raise ApiError(400, "weak_password", "Le mot de passe ne peut pas être vide.")
    return value


def password_digest(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return salt, digest


def password_matches(password, salt, expected, iterations=PASSWORD_ITERATIONS):
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(actual, expected)


def utc_timestamp():
    return int(time.time())


def format_timestamp(timestamp):
    if timestamp is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp))


def model_configuration_status():
    if HE_MODEL_CONFIG_PATH is None:
        return False, "Aucun modèle n’est configuré ; l’inférence est désactivée.", []
    try:
        if (
            not HE_MODEL_CONFIG_PATH.is_file()
            or HE_MODEL_CONFIG_PATH.is_relative_to(WEB_ROOT)
            or HE_MODEL_CONFIG_PATH.stat().st_size > MAX_MODEL_CONFIG_BYTES
        ):
            raise ValueError("Invalid model configuration file")
        lines = HE_MODEL_CONFIG_PATH.read_text(encoding="utf-8").splitlines()
        if (
            len(lines) != 4
            or lines[0] != "MEDHE-LOGISTIC-MODEL-V1"
            or not lines[1].startswith("features=")
            or not lines[2].startswith("weights=")
            or not lines[3].startswith("bias=")
        ):
            raise ValueError("Invalid model configuration format")
        feature_names = lines[1][len("features=") :].split(",")
        if (
            len(feature_names) != 2
            or any(
                not name.strip()
                or len(name) > 64
                or any(ord(character) < 32 for character in name)
                for name in feature_names
            )
        ):
            raise ValueError("The configured model must declare two feature names")
        raw_weights = lines[2][len("weights=") :].split(",")
        if len(raw_weights) != 2 or any(not item for item in raw_weights):
            raise ValueError("The configured model must have two feature weights")
        raw_bias = lines[3][len("bias=") :]
        if any(not MODEL_NUMBER_PATTERN.fullmatch(item) for item in (*raw_weights, raw_bias)):
            raise ValueError("Model parameters must be numeric")
        weights = [float(item) for item in raw_weights]
        bias = float(raw_bias)
        if not all(math.isfinite(value) for value in (*weights, bias)):
            raise ValueError("Model parameters must be finite")
        if sum(abs(value) for value in weights) + abs(bias) > 4:
            raise ValueError("Model parameters exceed the supported CKKS range")
    except (OSError, UnicodeError, TypeError, ValueError):
        return False, "La configuration du modèle est invalide ; l’inférence est désactivée.", []
    return True, None, [name.strip() for name in feature_names]


def record_audit(connection, user_id, actor_email, action, target_email=None, success=True):
    connection.execute(
        """INSERT INTO audit_log
           (user_id, actor_email, action, target_email, success, created_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (user_id, actor_email, action, target_email, int(success), utc_timestamp()),
    )


def public_user(row):
    return {
        "id": row["id"],
        "email": row["email"],
        "display_name": row["display_name"],
        "role": row["role"],
        "role_label": ROLES[row["role"]],
        "is_active": bool(row["is_active"]),
        "must_change_password": bool(row["must_change_password"]),
        "created_at": format_timestamp(row["created_at"]),
        "last_login_at": format_timestamp(row["last_login_at"]),
    }


def insert_user(connection, display_name, email, role, password, must_change_password):
    salt, digest = password_digest(password)
    cursor = connection.execute(
        """INSERT INTO users
           (email, display_name, role, password_salt, password_hash,
            password_iterations, must_change_password, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            email,
            display_name,
            role,
            salt,
            digest,
            PASSWORD_ITERATIONS,
            int(must_change_password),
            utc_timestamp(),
        ),
    )
    return cursor.lastrowid


def validate_display_name(value):
    if not isinstance(value, str):
        raise ApiError(400, "invalid_name", "Le nom affiché est obligatoire.")
    name = " ".join(value.split())
    if not 2 <= len(name) <= 100:
        raise ApiError(400, "invalid_name", "Le nom doit contenir entre 2 et 100 caractères.")
    return name


def generate_temporary_password():
    return secrets.token_urlsafe(24)


def totp_fernet(database_path):
    key_path = Path(database_path).parent / "totp-encryption.key"
    try:
        key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            descriptor = os.open(
                key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
        except FileExistsError:
            pass
        else:
            with os.fdopen(descriptor, "wb") as key_file:
                key_file.write(Fernet.generate_key())
        if os.name == "posix":
            key_path.chmod(0o600)
        return Fernet(key_path.read_bytes())
    except (OSError, ValueError) as error:
        raise TwoFactorStorageError from error


def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def verify_totp(secret, supplied_code, now=None):
    if not isinstance(supplied_code, str) or not re.fullmatch(r"\d{6}", supplied_code):
        return False
    try:
        secret_bytes = base64.b32decode(secret + "=" * (-len(secret) % 8))
    except (ValueError, base64.binascii.Error):
        return False
    counter = int((time.time() if now is None else now) // 30)
    for offset in (-1, 0, 1):
        digest = hmac.new(
            secret_bytes,
            struct.pack(">Q", counter + offset),
            hashlib.sha1,
        ).digest()
        truncated = int.from_bytes(digest[digest[-1] & 0x0F :][:4], "big") & 0x7FFFFFFF
        expected = f"{truncated % 1_000_000:06d}"
        if hmac.compare_digest(expected, supplied_code):
            return True
    return False


def create_tls_context(certificate_path, key_path):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate_path, key_path)
    return context


class MedHEHandler(BaseHTTPRequestHandler):
    server_version = "MedHELocal/1.0"
    sys_version = ""

    @property
    def database_path(self):
        return getattr(self.server, "database_path", DATABASE_PATH)

    @property
    def request_path(self):
        return urlsplit(self.path).path

    def log_message(self, format_string, *args):
        # Avoid writing request details, which may contain account identifiers.
        sys.stderr.write(f"{self.log_date_time_string()} {self.address_string()} request\n")

    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if getattr(self.server, "is_tls", False):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'",
        )
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, status, payload, headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for name, value in headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, error):
        self._send_json(error.status, {"error": error.code, "message": error.message})

    def _read_json(self, maximum_bytes=MAX_REQUEST_BYTES):
        content_type = self.headers.get("Content-Type", "")
        if not content_type.lower().startswith("application/json"):
            raise ApiError(415, "unsupported_media_type", "Le contenu doit être au format JSON.")
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ApiError(400, "invalid_content_length", "Taille de requête invalide.") from exc
        if length < 1 or length > maximum_bytes:
            raise ApiError(413, "request_too_large", "La requête est vide ou trop volumineuse.")
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ApiError(400, "invalid_json", "JSON invalide.") from exc
        if not isinstance(payload, dict):
            raise ApiError(400, "invalid_json", "Un objet JSON est attendu.")
        return payload

    def _require_same_origin(self):
        origin = self.headers.get("Origin")
        if origin is None:
            return
        parsed = urlsplit(origin)
        expected_host = self.headers.get("Host", "")
        expected_scheme = "https" if getattr(self.server, "is_tls", False) else "http"
        if parsed.scheme != expected_scheme or parsed.netloc != expected_host or parsed.path not in ("", "/"):
            raise ApiError(403, "invalid_origin", "Origine de requête refusée.")

    def _session_user(self):
        cookie_header = self.headers.get("Cookie", "")
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(cookie_header)
        except http.cookies.CookieError:
            return None
        morsel = cookie.get("medhe_session")
        if morsel is None:
            return None
        token_hash = hashlib.sha256(morsel.value.encode("ascii", errors="ignore")).hexdigest()
        now = utc_timestamp()
        with database(self.database_path) as connection:
            row = connection.execute(
                """SELECT s.csrf_token, s.expires_at, u.*
                   FROM sessions s JOIN users u ON u.id = s.user_id
                   WHERE s.token_hash = ?""",
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            if row["expires_at"] <= now or not row["is_active"]:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                return None
            result = dict(row)
            result["csrf_token"] = row["csrf_token"]
            return result

    def _require_session(self):
        user = self._session_user()
        if user is None:
            raise ApiError(401, "authentication_required", "Connexion requise.")
        return user

    def _require_csrf(self, user):
        received = self.headers.get("X-CSRF-Token", "")
        if not received or not hmac.compare_digest(received, user["csrf_token"]):
            raise ApiError(403, "csrf_failed", "Jeton de sécurité absent ou invalide.")

    def _require_admin(self):
        user = self._require_session()
        if user["must_change_password"]:
            raise ApiError(
                403,
                "password_change_required",
                "Changez votre mot de passe avant d’utiliser cette page.",
            )
        if user["role"] != "admin":
            raise ApiError(403, "forbidden", "Cette action est réservée à l’administrateur.")
        return user

    def _clear_session_cookie(self):
        secure = "; Secure" if getattr(self.server, "is_tls", False) else ""
        self.send_header(
            "Set-Cookie",
            f"medhe_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}",
        )

    def _serve_redirect(self, destination):
        self.send_response(302)
        self._security_headers()
        self.send_header("Location", destination)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _serve_static(self, head_only=False):
        request_path = unquote(self.request_path)
        if request_path in ("/", "/index.html"):
            self._serve_redirect("/web/index.html")
            return
        if request_path == "/auth.html":
            self._serve_redirect("/web/auth.html")
            return
        if request_path.startswith("/web/"):
            required_roles = PAGE_ROLE_ACCESS.get(Path(request_path).name)
            if required_roles is not None:
                user = self._session_user()
                if user is None:
                    destination = quote(request_path, safe="")
                    self._serve_redirect(f"/web/auth.html?next={destination}")
                    return
                if user["must_change_password"]:
                    self._serve_redirect("/web/auth.html")
                    return
                if user["role"] not in required_roles:
                    self._serve_redirect("/web/dashboard.html?denied=1")
                    return
                if request_path == "/web/inference.html":
                    self._serve_redirect("http://127.0.0.1:8766/")
                    return

        if request_path == "/favicon.svg":
            target = ROOT / "favicon.svg"
        elif request_path.startswith("/web/"):
            target = (WEB_ROOT / request_path[len("/web/") :]).resolve()
            if not target.is_relative_to(WEB_ROOT):
                self.send_error(404)
                return
        else:
            self.send_error(404)
            return

        if not target.is_file():
            self.send_error(404)
            return
        content = target.read_bytes()
        content_type, _ = mimetypes.guess_type(target.name)
        self.send_response(200)
        self._security_headers()
        self.send_header("Content-Type", f"{content_type or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if not head_only:
            self.wfile.write(content)

    def do_HEAD(self):
        self._serve_static(head_only=True)

    def do_GET(self):
        try:
            path = self.request_path
            if path == "/api/health":
                configured, model_message, feature_names = model_configuration_status()
                service_ready = HE_SERVER_PATH.is_file()
                inference_ready = configured and service_ready
                if configured and not service_ready:
                    model_message = "Le service C++ CKKS n’est pas compilé."
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "model_configured": configured,
                        "he_service_ready": service_ready,
                        "inference_ready": inference_ready,
                        "message": model_message,
                        "features": feature_names,
                    },
                )
                return
            if path == "/api/auth/me":
                user = self._session_user()
                if user is None:
                    raise ApiError(401, "authentication_required", "Connexion requise.")
                self._send_json(
                    200,
                    {
                        "user": public_user(user),
                        "csrf_token": user["csrf_token"],
                    },
                )
                return
            if path == "/api/auth/2fa/status":
                user = self._require_session()
                self._send_json(200, {"enabled": bool(user["totp_secret"])})
                return
            if path == "/api/patients":
                self._list_patients()
                return
            match = re.fullmatch(r"/api/patients/(PAT-[0-9A-F]{16})/analyses", path)
            if match:
                self._list_patient_analyses(match.group(1))
                return
            if path == "/api/reports":
                self._download_report()
                return
            if path == "/api/admin/users":
                self._require_admin()
                query = parse_qs(urlsplit(self.path).query)
                search = query.get("search", [""])[0].strip().casefold()
                if len(search) > 100:
                    raise ApiError(400, "invalid_search", "Recherche trop longue.")
                role = query.get("role", [""])[0]
                if role and role not in ROLES:
                    raise ApiError(400, "invalid_role", "Rôle invalide.")
                with database(self.database_path) as connection:
                    rows = connection.execute(
                        """SELECT * FROM users
                           WHERE (? = '' OR role = ?)
                             AND (? = '' OR instr(lower(email), ?) > 0
                                  OR instr(lower(display_name), ?) > 0)
                           ORDER BY created_at DESC, id DESC
                           LIMIT 500""",
                        (role, role, search, search, search),
                    ).fetchall()
                self._send_json(200, {"users": [public_user(row) for row in rows]})
                return
            if path == "/api/admin/stats":
                self._require_admin()
                now = utc_timestamp()
                with database(self.database_path) as connection:
                    user_count = connection.execute(
                        "SELECT COUNT(*) FROM users"
                    ).fetchone()[0]
                    session_count = connection.execute(
                        """SELECT COUNT(*) FROM sessions s
                           JOIN users u ON u.id = s.user_id
                           WHERE s.expires_at > ? AND u.is_active = 1""",
                        (now,),
                    ).fetchone()[0]
                    failed_count = connection.execute(
                        """SELECT COUNT(*) FROM audit_log
                           WHERE action = 'login_failed' AND created_at >= ?""",
                        (now - 24 * 60 * 60,),
                    ).fetchone()[0]
                self._send_json(
                    200,
                    {
                        "users": user_count,
                        "active_sessions": session_count,
                        "failed_logins_24h": failed_count,
                    },
                )
                return
            if path == "/api/admin/audit":
                user = self._require_session()
                if user["role"] not in {"admin", "auditor"}:
                    raise ApiError(403, "forbidden", "Accès au journal refusé.")
                if user["must_change_password"]:
                    raise ApiError(
                        403,
                        "password_change_required",
                        "Changez votre mot de passe avant de consulter le journal.",
                    )
                query = parse_qs(urlsplit(self.path).query)
                try:
                    limit = min(200, max(1, int(query.get("limit", ["50"])[0])))
                except ValueError as exc:
                    raise ApiError(400, "invalid_limit", "Limite invalide.") from exc
                with database(self.database_path) as connection:
                    rows = connection.execute(
                        """SELECT id, actor_email, action, target_email, success, created_at
                           FROM audit_log ORDER BY id DESC LIMIT ?""",
                        (limit,),
                    ).fetchall()
                self._send_json(
                    200,
                    {
                        "events": [
                            {
                                "id": row["id"],
                                "actor_email": row["actor_email"],
                                "action": row["action"],
                                "target_email": row["target_email"],
                                "success": bool(row["success"]),
                                "created_at": format_timestamp(row["created_at"]),
                            }
                            for row in rows
                        ]
                    },
                )
                return
            if path.startswith("/api/"):
                raise ApiError(404, "not_found", "Route API introuvable.")
            self._serve_static()
        except ApiError as error:
            self._send_error_json(error)
        except sqlite3.Error as error:
            sys.stderr.write(f"SQLite GET failure: {type(error).__name__}\n")
            self._send_json(500, {"error": "storage_error", "message": "Erreur du stockage local."})

    def do_POST(self):
        try:
            self._require_same_origin()
            path = self.request_path
            if path == "/api/auth/login":
                self._login()
                return
            if path == "/api/auth/logout":
                user = self._require_session()
                self._require_csrf(user)
                token = self._session_token_hash()
                with database(self.database_path) as connection:
                    connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token,))
                    record_audit(connection, user["id"], user["email"], "logout")
                self.send_response(204)
                self._security_headers()
                self._clear_session_cookie()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/api/auth/change-password":
                self._change_password()
                return
            if path == "/api/auth/2fa/setup":
                self._setup_two_factor()
                return
            if path == "/api/auth/2fa/enable":
                self._enable_two_factor()
                return
            if path == "/api/auth/2fa/disable":
                self._disable_two_factor()
                return
            if path == "/api/patients":
                self._create_patient()
                return
            if path == "/api/he/infer":
                self._infer_encrypted()
                return
            if path == "/api/admin/users":
                self._create_user()
                return
            match = re.fullmatch(r"/api/admin/users/([0-9]+)/reset-password", path)
            if match:
                self._reset_password(int(match.group(1)))
                return
            match = re.fullmatch(r"/api/admin/users/([0-9]+)/reset-2fa", path)
            if match:
                self._reset_two_factor(int(match.group(1)))
                return
            if path.startswith("/api/"):
                raise ApiError(404, "not_found", "Route API introuvable.")
            self.send_error(404)
        except ApiError as error:
            self._send_error_json(error)
        except sqlite3.Error as error:
            sys.stderr.write(f"SQLite POST failure: {type(error).__name__}\n")
            self._send_json(500, {"error": "storage_error", "message": "Erreur du stockage local."})

    def do_PATCH(self):
        try:
            self._require_same_origin()
            match = re.fullmatch(r"/api/admin/users/([0-9]+)", self.request_path)
            if not match:
                raise ApiError(404, "not_found", "Route API introuvable.")
            user = self._require_admin()
            self._require_csrf(user)
            self._update_user(user, int(match.group(1)))
        except ApiError as error:
            self._send_error_json(error)
        except sqlite3.Error as error:
            sys.stderr.write(f"SQLite PATCH failure: {type(error).__name__}\n")
            self._send_json(500, {"error": "storage_error", "message": "Erreur du stockage local."})

    def _require_patient_user(self):
        user = self._require_session()
        if user["must_change_password"]:
            raise ApiError(
                403,
                "password_change_required",
                "Changez votre mot de passe avant de gérer les dossiers.",
            )
        if user["role"] == "auditor":
            raise ApiError(403, "forbidden", "Le rôle auditeur ne peut pas consulter les dossiers.")
        return user

    def _list_patients(self):
        user = self._require_patient_user()
        with database(self.database_path) as connection:
            rows = connection.execute(
                """SELECT p.pseudonym, p.created_at, COUNT(a.id) AS analysis_count
                   FROM patients p
                   LEFT JOIN patient_analyses a ON a.pseudonym = p.pseudonym
                   WHERE (? = 1 OR p.owner_user_id = ?)
                   GROUP BY p.pseudonym
                   ORDER BY p.created_at DESC
                   LIMIT 500""",
                (int(user["role"] == "admin"), user["id"]),
            ).fetchall()
        self._send_json(
            200,
            {
                "patients": [
                    {
                        "pseudonym": row["pseudonym"],
                        "created_at": format_timestamp(row["created_at"]),
                        "analysis_count": row["analysis_count"],
                    }
                    for row in rows
                ]
            },
        )

    def _create_patient(self):
        user = self._require_patient_user()
        self._require_csrf(user)
        payload = self._read_json()
        if payload:
            raise ApiError(
                400,
                "invalid_patient",
                "Le dossier est pseudonymisé automatiquement; aucun identifiant patient ne doit être transmis.",
            )
        pseudonym = f"PAT-{secrets.token_hex(8).upper()}"
        with database(self.database_path) as connection:
            connection.execute(
                "INSERT INTO patients(pseudonym, owner_user_id, created_at) VALUES (?, ?, ?)",
                (pseudonym, user["id"], utc_timestamp()),
            )
            record_audit(
                connection, user["id"], user["email"], "patient_created", success=True
            )
        self._send_json(
            201,
            {"patient": {"pseudonym": pseudonym, "analysis_count": 0}},
        )

    def _list_patient_analyses(self, pseudonym):
        user = self._require_patient_user()
        with database(self.database_path) as connection:
            patient = connection.execute(
                "SELECT owner_user_id FROM patients WHERE pseudonym = ?",
                (pseudonym,),
            ).fetchone()
            if patient is None or (
                user["role"] != "admin" and patient["owner_user_id"] != user["id"]
            ):
                raise ApiError(404, "patient_not_found", "Dossier introuvable.")
            rows = connection.execute(
                """SELECT id, created_at FROM patient_analyses
                   WHERE pseudonym = ? ORDER BY created_at DESC LIMIT 200""",
                (pseudonym,),
            ).fetchall()
        self._send_json(
            200,
            {
                "analyses": [
                    {
                        "id": row["id"],
                        "created_at": format_timestamp(row["created_at"]),
                        "result_available": False,
                    }
                    for row in rows
                ]
            },
        )

    def _download_report(self):
        user = self._require_session()
        if user["must_change_password"]:
            raise ApiError(
                403,
                "password_change_required",
                "Changez votre mot de passe avant de générer un rapport.",
            )
        if user["role"] not in {"admin", "auditor"}:
            raise ApiError(403, "forbidden", "La génération des rapports est réservée aux rôles autorisés.")
        query = parse_qs(urlsplit(self.path).query)
        report_format = query.get("format", ["json"])[0].lower()
        if report_format not in {"json", "csv", "pdf"}:
            raise ApiError(400, "invalid_format", "Format demandé invalide.")
        now = utc_timestamp()
        with database(self.database_path) as connection:
            counts = {
                "users": connection.execute("SELECT COUNT(*) FROM users").fetchone()[0],
                "pseudonymous_records": connection.execute(
                    "SELECT COUNT(*) FROM patients"
                ).fetchone()[0],
                "encrypted_analyses": connection.execute(
                    "SELECT COUNT(*) FROM patient_analyses"
                ).fetchone()[0],
                "encrypted_inferences_24h": connection.execute(
                    """SELECT COUNT(*) FROM audit_log
                       WHERE action = 'he_inference' AND success = 1 AND created_at >= ?""",
                    (now - 24 * 60 * 60,),
                ).fetchone()[0],
                "failed_logins_24h": connection.execute(
                    """SELECT COUNT(*) FROM audit_log
                       WHERE action = 'login_failed' AND created_at >= ?""",
                    (now - 24 * 60 * 60,),
                ).fetchone()[0],
            }
        report = {
            "generated_at": format_timestamp(now),
            "scope": "Aggregated operational metrics only; no patient identifiers or clinical values.",
            "metrics": counts,
        }
        filename_date = time.strftime("%Y%m%d", time.gmtime(now))
        if report_format == "json":
            content = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
            content_type = "application/json; charset=utf-8"
            filename = f"medhe-report-{filename_date}.json"
        elif report_format == "csv":
            stream = io.StringIO(newline="")
            writer = csv.writer(stream)
            writer.writerow(("section", "metric", "value", "unit"))
            writer.writerow(("report", "generated_at", report["generated_at"], "utc"))
            for name, value in counts.items():
                writer.writerow(("operations", name, value, "count"))
            content = stream.getvalue().encode("utf-8")
            content_type = "text/csv; charset=utf-8"
            filename = f"medhe-report-{filename_date}.csv"
        else:
            from reportlab.lib.pagesizes import A4
            from reportlab.pdfgen import canvas

            stream = io.BytesIO()
            document = canvas.Canvas(stream, pagesize=A4)
            text = document.beginText(50, 790)
            text.setFont("Helvetica", 12)
            text.textLine("MedHE Secure AI - Rapport operationnel")
            text.textLine(f"Genere le : {report['generated_at']}")
            text.textLine("")
            for name, value in counts.items():
                text.textLine(f"{name}: {value}")
            text.textLine("")
            text.textLine("Aucune donnee clinique ni aucun identifiant patient.")
            document.drawText(text)
            document.save()
            content = stream.getvalue()
            content_type = "application/pdf"
            filename = f"medhe-report-{filename_date}.pdf"
        self.send_response(200)
        self._security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _setup_two_factor(self):
        user = self._require_session()
        self._require_csrf(user)
        payload = self._read_json()
        password = payload.get("password")
        with database(self.database_path) as connection:
            row = connection.execute(
                "SELECT * FROM users WHERE id = ?", (user["id"],)
            ).fetchone()
            if not isinstance(password, str) or len(password) > 256 or not password_matches(
                password,
                row["password_salt"],
                row["password_hash"],
                row["password_iterations"],
            ):
                raise ApiError(403, "invalid_password", "Mot de passe incorrect.")
            if row["totp_secret"]:
                raise ApiError(409, "two_factor_enabled", "La 2FA est déjà activée.")
            secret = generate_totp_secret()
            try:
                encrypted_secret = totp_fernet(self.database_path).encrypt(
                    secret.encode("ascii")
                )
            except TwoFactorStorageError as error:
                raise ApiError(
                    500,
                    "two_factor_storage_error",
                    "Le stockage chiffré 2FA est indisponible.",
                ) from error
            connection.execute(
                "UPDATE users SET totp_pending_secret = ? WHERE id = ?",
                (encrypted_secret, user["id"]),
            )
            record_audit(connection, user["id"], user["email"], "two_factor_setup_started")
        label = quote(f"MedHE:{user['email']}", safe="")
        uri = (
            f"otpauth://totp/{label}?secret={secret}&issuer=MedHE%20Secure%20AI"
            "&algorithm=SHA1&digits=6&period=30"
        )
        self._send_json(200, {"secret": secret, "otpauth_uri": uri})

    def _enable_two_factor(self):
        user = self._require_session()
        self._require_csrf(user)
        code = self._read_json().get("code")
        with database(self.database_path) as connection:
            row = connection.execute(
                "SELECT totp_pending_secret FROM users WHERE id = ?", (user["id"],)
            ).fetchone()
            if not row["totp_pending_secret"]:
                raise ApiError(409, "two_factor_not_pending", "Commencez d’abord la configuration 2FA.")
            try:
                secret = totp_fernet(self.database_path).decrypt(
                    row["totp_pending_secret"]
                ).decode("ascii")
            except (
                InvalidToken,
                UnicodeDecodeError,
                TwoFactorStorageError,
            ) as error:
                raise ApiError(
                    500,
                    "two_factor_storage_error",
                    "La configuration 2FA est indisponible; recommencez l’activation.",
                ) from error
            if not verify_totp(secret, code):
                raise ApiError(400, "invalid_two_factor_code", "Le code d’authentification est incorrect.")
            connection.execute(
                """UPDATE users SET totp_secret = totp_pending_secret,
                   totp_pending_secret = NULL WHERE id = ?""",
                (user["id"],),
            )
            record_audit(connection, user["id"], user["email"], "two_factor_enabled")
        self._send_json(200, {"enabled": True})

    def _disable_two_factor(self):
        user = self._require_session()
        self._require_csrf(user)
        payload = self._read_json()
        password = payload.get("password")
        code = payload.get("code")
        with database(self.database_path) as connection:
            row = connection.execute(
                "SELECT * FROM users WHERE id = ?", (user["id"],)
            ).fetchone()
            if not row["totp_secret"]:
                raise ApiError(409, "two_factor_disabled", "La 2FA n’est pas activée.")
            if not isinstance(password, str) or len(password) > 256 or not password_matches(
                password,
                row["password_salt"],
                row["password_hash"],
                row["password_iterations"],
            ):
                raise ApiError(403, "invalid_password", "Mot de passe incorrect.")
            try:
                secret = totp_fernet(self.database_path).decrypt(
                    row["totp_secret"]
                ).decode("ascii")
            except (
                InvalidToken,
                UnicodeDecodeError,
                TwoFactorStorageError,
            ) as error:
                raise ApiError(
                    500,
                    "two_factor_storage_error",
                    "La configuration 2FA est indisponible.",
                ) from error
            if not verify_totp(secret, code):
                raise ApiError(400, "invalid_two_factor_code", "Le code d’authentification est incorrect.")
            connection.execute(
                "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL WHERE id = ?",
                (user["id"],),
            )
            record_audit(connection, user["id"], user["email"], "two_factor_disabled")
        self._send_json(200, {"enabled": False})

    def _reset_two_factor(self, target_id):
        actor = self._require_admin()
        self._require_csrf(actor)
        if target_id == actor["id"]:
            raise ApiError(400, "self_reset_not_allowed", "Utilisez les paramètres de sécurité de votre compte.")
        with database(self.database_path) as connection:
            target = connection.execute(
                "SELECT id, email FROM users WHERE id = ?", (target_id,)
            ).fetchone()
            if target is None:
                raise ApiError(404, "user_not_found", "Compte introuvable.")
            connection.execute(
                "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL WHERE id = ?",
                (target_id,),
            )
            connection.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
            record_audit(
                connection, actor["id"], actor["email"], "two_factor_reset", target["email"]
            )
        self._send_json(200, {"ok": True})

    def _session_token_hash(self):
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return ""
        morsel = cookie.get("medhe_session")
        if morsel is None:
            return ""
        return hashlib.sha256(morsel.value.encode("ascii", errors="ignore")).hexdigest()

    def _record_he_inference(self, user, success):
        with database(self.database_path) as connection:
            record_audit(
                connection,
                user["id"],
                user["email"],
                "he_inference",
                success=success,
            )

    def _infer_encrypted(self):
        user = self._require_session()
        if user["must_change_password"]:
            raise ApiError(
                403,
                "password_change_required",
                "Changez votre mot de passe avant de lancer une analyse.",
            )
        if user["role"] == "auditor":
            raise ApiError(
                403,
                "forbidden",
                "Le rôle auditeur ne peut pas lancer une analyse.",
            )
        self._require_csrf(user)

        try:
            payload = self._read_json(MAX_HE_REQUEST_BYTES)
            patient_pseudonym = payload.get("patient_pseudonym")
            if patient_pseudonym is not None:
                if not isinstance(patient_pseudonym, str) or not re.fullmatch(
                    r"PAT-[0-9A-F]{16}", patient_pseudonym
                ):
                    raise ApiError(
                        400, "invalid_patient", "Identifiant pseudonymisé invalide."
                    )
                with database(self.database_path) as connection:
                    patient = connection.execute(
                        "SELECT owner_user_id FROM patients WHERE pseudonym = ?",
                        (patient_pseudonym,),
                    ).fetchone()
                if patient is None or (
                    user["role"] != "admin" and patient["owner_user_id"] != user["id"]
                ):
                    raise ApiError(404, "patient_not_found", "Dossier introuvable.")
            encoded_request = payload.get("request_b64")
            maximum_encoded_length = ((MAX_HE_WIRE_BYTES + 2) // 3) * 4
            if (
                not isinstance(encoded_request, str)
                or not encoded_request
                or len(encoded_request) > maximum_encoded_length
            ):
                raise ApiError(
                    400,
                    "invalid_encrypted_request",
                    "La requête chiffrée est absente ou trop volumineuse.",
                )
            try:
                wire_request = base64.b64decode(encoded_request, validate=True)
            except (binascii.Error, ValueError) as error:
                raise ApiError(
                    400,
                    "invalid_encrypted_request",
                    "La requête chiffrée n’est pas un Base64 valide.",
                ) from error
            self._validate_he_wire_request(wire_request)
            configured, model_message, _ = model_configuration_status()
            if not configured:
                raise ApiError(
                    503,
                    "he_model_not_configured",
                    model_message,
                )
            try:
                completed = subprocess.run(
                    [str(HE_SERVER_PATH), str(HE_MODEL_CONFIG_PATH)],
                    input=wire_request,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=ROOT,
                    timeout=120,
                    check=False,
                )
            except FileNotFoundError as error:
                raise ApiError(
                    503,
                    "he_service_unavailable",
                    "Le service C++ est absent. Compilez d’abord le projet.",
                ) from error
            except subprocess.TimeoutExpired as error:
                raise ApiError(
                    504,
                    "he_inference_timeout",
                    "Le calcul chiffré a dépassé le délai autorisé.",
                ) from error
            except OSError as error:
                sys.stderr.write(f"Unable to start HE evaluator: {type(error).__name__}\n")
                raise ApiError(
                    503,
                    "he_service_unavailable",
                    "Le service C++ ne peut pas être démarré.",
                ) from error
            if completed.returncode != 0:
                sys.stderr.write(
                    f"HE evaluator failed with exit status {completed.returncode}\n"
                )
                raise ApiError(
                    502,
                    "he_inference_failed",
                    "Le service C++ n’a pas pu traiter la requête chiffrée.",
                )
            if not completed.stdout or len(completed.stdout) > MAX_HE_PART_BYTES:
                raise ApiError(
                    502,
                    "invalid_he_response",
                    "Le service C++ a renvoyé un résultat chiffré invalide.",
                )
            analysis_id = None
            with database(self.database_path) as connection:
                if patient_pseudonym:
                    evaluation_size = int.from_bytes(wire_request[12:16], "big")
                    encrypted_input = wire_request[20 + evaluation_size :]
                    cursor = connection.execute(
                        """INSERT INTO patient_analyses
                           (pseudonym, created_by, encrypted_input, encrypted_result, created_at)
                           VALUES (?, ?, ?, ?, ?)""",
                        (
                            patient_pseudonym,
                            user["id"],
                            encrypted_input,
                            completed.stdout,
                            utc_timestamp(),
                        ),
                    )
                    analysis_id = cursor.lastrowid
                record_audit(
                    connection, user["id"], user["email"], "he_inference", success=True
                )
            self._send_json(
                200,
                {
                    "encrypted_result_b64": base64.b64encode(completed.stdout).decode("ascii"),
                    "analysis_id": analysis_id,
                },
            )
        except ApiError:
            self._record_he_inference(user, False)
            raise

    @staticmethod
    def _validate_he_wire_request(wire_request):
        if not isinstance(wire_request, bytes) or not 20 <= len(wire_request) <= MAX_HE_WIRE_BYTES:
            raise ApiError(
                400,
                "invalid_encrypted_request",
                "La requête chiffrée a une taille invalide.",
            )
        if wire_request[:8] != b"MEDHE01\0":
            raise ApiError(
                400,
                "invalid_encrypted_request",
                "La requête chiffrée utilise un format inconnu.",
            )
        feature_count = int.from_bytes(wire_request[8:12], "big")
        evaluation_size = int.from_bytes(wire_request[12:16], "big")
        ciphertext_size = int.from_bytes(wire_request[16:20], "big")
        if (
            feature_count != 2
            or evaluation_size < 1
            or evaluation_size > MAX_HE_EVALUATION_KEY_BYTES
            or ciphertext_size < 1
            or ciphertext_size > MAX_HE_PART_BYTES
            or evaluation_size + ciphertext_size != len(wire_request) - 20
        ):
            raise ApiError(
                400,
                "invalid_encrypted_request",
                "La requête chiffrée contient des tailles incohérentes.",
            )

    def _login(self):
        payload = self._read_json()
        try:
            email = normalize_email(payload.get("email"))
        except ApiError:
            email = str(payload.get("email", "")).strip().casefold()[:254]
        password = payload.get("password")
        if not isinstance(password, str) or len(password) > 256:
            password = ""
        now = utc_timestamp()
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        response = None
        retry_after = LOCKOUT_SECONDS

        with database(self.database_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            attempt = connection.execute(
                "SELECT failures, locked_until FROM login_attempts WHERE email = ?",
                (email,),
            ).fetchone()
            if attempt and attempt["locked_until"] and attempt["locked_until"] > now:
                retry_after = max(1, attempt["locked_until"] - now)
                response = (429, {"error": "temporarily_locked", "message": "Trop de tentatives. Réessayez plus tard."})
            else:
                row = connection.execute(
                    "SELECT * FROM users WHERE email = ?", (email,)
                ).fetchone()
                salt = row["password_salt"] if row else DUMMY_SALT
                expected = row["password_hash"] if row else DUMMY_HASH
                iterations = row["password_iterations"] if row else PASSWORD_ITERATIONS
                matches = password_matches(password, salt, expected, iterations)
                credentials_valid = row is not None and matches and row["is_active"]
                totp_error = None
                if credentials_valid and row["totp_secret"]:
                    try:
                        totp_secret = totp_fernet(self.database_path).decrypt(
                            row["totp_secret"]
                        ).decode("ascii")
                    except (
                        InvalidToken,
                        UnicodeDecodeError,
                        TwoFactorStorageError,
                    ) as error:
                        sys.stderr.write("Unable to decrypt stored TOTP secret\n")
                        raise ApiError(
                            500,
                            "two_factor_storage_error",
                            "La configuration 2FA est indisponible; contactez l’administrateur.",
                        ) from error
                    supplied_code = payload.get("totp_code")
                    if not isinstance(supplied_code, str) or not supplied_code:
                        totp_error = "two_factor_required"
                    elif not verify_totp(totp_secret, supplied_code):
                        totp_error = "invalid_two_factor_code"
                if not credentials_valid or totp_error:
                    failures = attempt["failures"] if attempt and attempt["locked_until"] is None else 0
                    failures = failures + 1
                    locked_until = now + LOCKOUT_SECONDS if failures >= LOCKOUT_THRESHOLD else None
                    connection.execute(
                        """INSERT INTO login_attempts(email, failures, locked_until)
                           VALUES (?, ?, ?)
                           ON CONFLICT(email) DO UPDATE SET
                             failures = excluded.failures,
                             locked_until = excluded.locked_until""",
                        (email, failures, locked_until),
                    )
                    record_audit(connection, None, email, "login_failed", success=False)
                    if locked_until:
                        response = (429, {"error": "temporarily_locked", "message": "Trop de tentatives. Réessayez plus tard."})
                    elif totp_error == "two_factor_required":
                        response = (
                            428,
                            {
                                "error": "two_factor_required",
                                "message": "Saisissez le code de votre application d’authentification.",
                            },
                        )
                    elif totp_error:
                        response = (
                            401,
                            {
                                "error": "invalid_two_factor_code",
                                "message": "Le code d’authentification est incorrect.",
                            },
                        )
                    else:
                        response = (401, {"error": "invalid_credentials", "message": "Adresse courriel ou mot de passe incorrect."})
                else:
                    connection.execute(
                        "UPDATE login_attempts SET failures = 0, locked_until = NULL WHERE email = ?",
                        (email,),
                    )
                    connection.execute(
                        "UPDATE users SET last_login_at = ? WHERE id = ?", (now, row["id"])
                    )
                    connection.execute(
                        """INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at)
                           VALUES (?, ?, ?, ?, ?)""",
                        (
                            hashlib.sha256(token.encode("ascii")).hexdigest(),
                            row["id"],
                            csrf_token,
                            now,
                            now + SESSION_TTL_SECONDS,
                        ),
                    )
                    record_audit(connection, row["id"], email, "login_success")
                    updated = dict(row)
                    updated["last_login_at"] = now
                    response = (
                        200,
                        {
                            "user": public_user(updated),
                            "csrf_token": csrf_token,
                        },
                    )

        status, body = response
        headers = {}
        if status == 200:
            secure = "; Secure" if getattr(self.server, "is_tls", False) else ""
            headers["Set-Cookie"] = (
                f"medhe_session={token}; Path=/; HttpOnly; SameSite=Strict; "
                f"Max-Age={SESSION_TTL_SECONDS}{secure}"
            )
        if status == 429:
            headers["Retry-After"] = str(retry_after)
        self._send_json(status, body, headers)

    def _change_password(self):
        user = self._require_session()
        self._require_csrf(user)
        payload = self._read_json()
        current_password = payload.get("current_password")
        new_password = validate_password(payload.get("new_password"))
        if not isinstance(current_password, str) or len(current_password) > 256:
            raise ApiError(400, "invalid_password", "Mot de passe actuel invalide.")
        with database(self.database_path) as connection:
            row = connection.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
            if not password_matches(
                current_password,
                row["password_salt"],
                row["password_hash"],
                row["password_iterations"],
            ):
                raise ApiError(400, "current_password_incorrect", "Mot de passe actuel incorrect.")
            salt, digest = password_digest(new_password)
            connection.execute(
                """UPDATE users SET password_salt = ?, password_hash = ?,
                   password_iterations = ?, must_change_password = 0 WHERE id = ?""",
                (salt, digest, PASSWORD_ITERATIONS, user["id"]),
            )
            current_session = self._session_token_hash()
            connection.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                (user["id"], current_session),
            )
            record_audit(connection, user["id"], user["email"], "password_changed")
        self._send_json(200, {"ok": True})

    def _create_user(self):
        user = self._require_admin()
        self._require_csrf(user)
        payload = self._read_json()
        display_name = validate_display_name(payload.get("display_name"))
        email = normalize_email(payload.get("email"))
        role = payload.get("role")
        if role not in ROLES:
            raise ApiError(400, "invalid_role", "Rôle invalide.")
        temporary_password = generate_temporary_password()
        try:
            with database(self.database_path) as connection:
                user_id = insert_user(
                    connection, display_name, email, role, temporary_password, True
                )
                row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                record_audit(connection, user["id"], user["email"], "user_created", email)
        except sqlite3.IntegrityError as exc:
            raise ApiError(409, "email_in_use", "Cette adresse courriel est déjà utilisée.") from exc
        self._send_json(
            201,
            {"user": public_user(row), "temporary_password": temporary_password},
        )

    def _update_user(self, actor, target_id):
        payload = self._read_json()
        if not payload or set(payload) - {"role", "is_active"}:
            raise ApiError(400, "invalid_update", "Modification invalide.")
        role = payload.get("role")
        active = payload.get("is_active")
        if role is not None and role not in ROLES:
            raise ApiError(400, "invalid_role", "Rôle invalide.")
        if active is not None and not isinstance(active, bool):
            raise ApiError(400, "invalid_status", "État de compte invalide.")
        with database(self.database_path) as connection:
            target = connection.execute("SELECT * FROM users WHERE id = ?", (target_id,)).fetchone()
            if target is None:
                raise ApiError(404, "user_not_found", "Compte introuvable.")
            new_role = role if role is not None else target["role"]
            new_active = int(active) if active is not None else target["is_active"]
            if target["role"] == "admin" and target["is_active"] and (
                new_role != "admin" or not new_active
            ):
                admin_count = connection.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
                ).fetchone()[0]
                if admin_count <= 1:
                    raise ApiError(
                        409,
                        "last_admin",
                        "Le dernier administrateur actif ne peut pas être désactivé ou rétrogradé.",
                    )
            if target_id == actor["id"] and (
                new_role != "admin" or not new_active
            ):
                raise ApiError(
                    409,
                    "self_account_change",
                    "Vous ne pouvez pas désactiver ou rétrograder votre propre compte.",
                )
            connection.execute(
                "UPDATE users SET role = ?, is_active = ? WHERE id = ?",
                (new_role, new_active, target_id),
            )
            if not new_active:
                connection.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
            record_audit(
                connection,
                actor["id"],
                actor["email"],
                "user_updated",
                target["email"],
            )
            updated = connection.execute(
                "SELECT * FROM users WHERE id = ?", (target_id,)
            ).fetchone()
        self._send_json(200, {"user": public_user(updated)})

    def _reset_password(self, target_id):
        actor = self._require_admin()
        self._require_csrf(actor)
        temporary_password = generate_temporary_password()
        salt, digest = password_digest(temporary_password)
        with database(self.database_path) as connection:
            target = connection.execute("SELECT * FROM users WHERE id = ?", (target_id,)).fetchone()
            if target is None:
                raise ApiError(404, "user_not_found", "Compte introuvable.")
            if target_id == actor["id"]:
                raise ApiError(400, "self_reset_not_allowed", "Utilisez le formulaire de changement de mot de passe.")
            connection.execute(
                """UPDATE users SET password_salt = ?, password_hash = ?,
                   password_iterations = ?, must_change_password = 1 WHERE id = ?""",
                (salt, digest, PASSWORD_ITERATIONS, target_id),
            )
            connection.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
            record_audit(
                connection, actor["id"], actor["email"], "password_reset", target["email"]
            )
        self._send_json(200, {"temporary_password": temporary_password})


def create_initial_admin(email, display_name, password, path=DATABASE_PATH):
    email = normalize_email(email)
    display_name = validate_display_name(display_name)
    password = validate_password(password)
    initialize_database(path)
    with database(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        admin_count = connection.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()[0]
        if admin_count:
            raise ValueError("Un administrateur actif existe déjà.")
        try:
            user_id = insert_user(connection, display_name, email, "admin", password, False)
        except sqlite3.IntegrityError as exc:
            raise ValueError("Cette adresse courriel est déjà utilisée.") from exc
        record_audit(connection, user_id, email, "admin_bootstrapped")
    return user_id


def replace_admin(old_email, new_email, display_name, password, path=DATABASE_PATH):
    old_email = normalize_email(old_email)
    new_email = normalize_email(new_email)
    display_name = validate_display_name(display_name)
    password = validate_password(password)
    initialize_database(path)
    with database(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        old = connection.execute(
            "SELECT id FROM users WHERE email = ? AND role = 'admin'", (old_email,)
        ).fetchone()
        if old is None:
            raise ValueError("Aucun administrateur avec ce courriel.")
        try:
            new_id = insert_user(connection, display_name, new_email, "admin", password, False)
        except sqlite3.IntegrityError as exc:
            raise ValueError("Le nouveau courriel est déjà utilisé.") from exc
        # Transférer les données avant la suppression (sinon ON DELETE CASCADE les efface)
        connection.execute(
            "UPDATE patients SET owner_user_id = ? WHERE owner_user_id = ?",
            (new_id, old["id"]),
        )
        connection.execute(
            "UPDATE patient_analyses SET created_by = ? WHERE created_by = ?",
            (new_id, old["id"]),
        )
        connection.execute("DELETE FROM users WHERE id = ?", (old["id"],))
        connection.execute("DELETE FROM login_attempts WHERE email = ?", (old_email,))
        record_audit(connection, new_id, new_email, "admin_replaced", old_email)
    return new_id


def run_server(host, port, tls_cert=None, tls_key=None):
    if host != "localhost":
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("Le backend est limité à localhost; ne l’exposez pas sur le réseau.") from exc
        if not address.is_loopback:
            raise ValueError("Le backend est limité à localhost; ne l’exposez pas sur le réseau.")
    initialize_database()
    server = ThreadingHTTPServer((host, port), MedHEHandler)
    server.daemon_threads = True
    server.database_path = DATABASE_PATH
    server.is_tls = bool(tls_cert)
    try:
        if tls_cert:
            context = create_tls_context(tls_cert, tls_key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
    except (OSError, ssl.SSLError):
        server.server_close()
        raise
    scheme = "https" if tls_cert else "http"
    print(f"MedHE backend disponible sur {scheme}://{host}:{port} (localhost uniquement)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du backend.")
    finally:
        server.server_close()


def main():
    parser = argparse.ArgumentParser(description="Backend local MedHE Secure AI")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("create-admin", help="Créer le premier compte administrateur")
    commands.add_parser("replace-admin", help="Remplacer l’administrateur existant par un nouveau")
    serve_parser = commands.add_parser("serve", help="Lancer l’application web et son API locale")
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8765)
    serve_parser.add_argument("--tls-cert", type=Path)
    serve_parser.add_argument("--tls-key", type=Path)
    args = parser.parse_args()

    if args.command == "create-admin":
        email = input("Courriel administrateur : ")
        name = input("Nom affiché : ")
        password = getpass.getpass("Mot de passe (12 caractères minimum) : ")
        confirmation = getpass.getpass("Confirmer le mot de passe : ")
        if password != confirmation:
            parser.error("Les mots de passe ne correspondent pas.")
        try:
            user_id = create_initial_admin(email, name, password)
        except (ApiError, ValueError) as exc:
            parser.error(str(exc))
        print(f"Compte administrateur créé (id {user_id}).")
        return
    if args.command == "replace-admin":
        old_email = input("Courriel de l’ancien administrateur : ")
        email = input("Courriel du nouvel administrateur : ")
        name = input("Nom affiché : ")
        password = getpass.getpass("Mot de passe (12 caractères minimum) : ")
        confirmation = getpass.getpass("Confirmer le mot de passe : ")
        if password != confirmation:
            parser.error("Les mots de passe ne correspondent pas.")
        try:
            user_id = replace_admin(old_email, email, name, password)
        except (ApiError, ValueError) as exc:
            parser.error(str(exc))
        print(f"Nouvel administrateur créé (id {user_id}), ancien compte supprimé.")
        return
    try:
        if bool(args.tls_cert) != bool(args.tls_key):
            raise ValueError("--tls-cert et --tls-key doivent être fournis ensemble.")
        if args.tls_cert and (not args.tls_cert.is_file() or not args.tls_key.is_file()):
            raise ValueError("Le certificat TLS ou sa clé privée est introuvable.")
        run_server(args.host, args.port, args.tls_cert, args.tls_key)
    except (ValueError, OSError, ssl.SSLError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()