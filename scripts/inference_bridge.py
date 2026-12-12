#!/usr/bin/env python3
import argparse
import hashlib
import http.cookiejar
import http.cookies
import ipaddress
import json
import math
import re
import secrets
import select
import ssl
import subprocess
import sys
import time
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB_ROOT = ROOT / "web"
sys.path.insert(0, str(ROOT))

from scripts.he_infer import (  # noqa: E402
    BackendError,
    CLIENT_PATH,
    check_backend,
    post_json,
    validate_server_url,
)

MAX_BODY_BYTES = 8192
CLIENT_TIMEOUT_SECONDS = 120
BRIDGE_SESSION_TTL = 30 * 60
PATIENT_PATTERN = re.compile(r"PAT-[0-9A-F]{16}\Z")
FEATURE_PATTERN = re.compile(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?\Z")
INFERENCE_ROLES = {"admin", "doctor", "researcher", "client"}


class BridgeError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code


def validate_login_payload(payload):
    if not isinstance(payload, dict):
        raise BridgeError(400, "invalid_request", "La requête est invalide.")
    email = payload.get("email")
    password = payload.get("password")
    totp_code = payload.get("totp_code", "")
    if not isinstance(email, str) or not email.strip() or len(email) > 254:
        raise BridgeError(400, "invalid_email", "Saisissez une adresse courriel valide.")
    if not isinstance(password, str) or not password or len(password) > 256:
        raise BridgeError(400, "invalid_password", "Saisissez votre mot de passe.")
    if not isinstance(totp_code, str) or (totp_code and not re.fullmatch(r"\d{6}", totp_code)):
        raise BridgeError(400, "invalid_two_factor_code", "Le code 2FA doit contenir six chiffres.")
    return {"email": email.strip(), "password": password, "totp_code": totp_code}


def validate_inference_payload(payload):
    if not isinstance(payload, dict):
        raise BridgeError(400, "invalid_request", "La requête est invalide.")
    features = payload.get("features")
    patient_pseudonym = payload.get("patient_pseudonym", "")
    if not isinstance(features, list) or len(features) != 2:
        raise BridgeError(400, "invalid_features", "Saisissez exactement deux caractéristiques.")
    checked_features = []
    for feature in features:
        if not isinstance(feature, (str, int, float)) or isinstance(feature, bool):
            raise BridgeError(400, "invalid_features", "Les caractéristiques doivent être numériques.")
        text = str(feature).strip()
        if not FEATURE_PATTERN.fullmatch(text):
            raise BridgeError(400, "invalid_features", "Les caractéristiques doivent être numériques.")
        value = float(text)
        if not math.isfinite(value) or not -1 <= value <= 1:
            raise BridgeError(
                400,
                "invalid_features",
                "Chaque caractéristique doit être finie et comprise entre -1 et 1.",
            )
        checked_features.append(format(value, ".17g"))
    if not isinstance(patient_pseudonym, str) or (
        patient_pseudonym and not PATIENT_PATTERN.fullmatch(patient_pseudonym)
    ):
        raise BridgeError(400, "invalid_patient", "L’identifiant pseudonymisé est invalide.")
    return {
        "features": checked_features,
        "patient_pseudonym": patient_pseudonym,
    }


def build_opener(ca_cert=None):
    handlers = [
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    ]
    if ca_cert:
        handlers.append(
            urllib.request.HTTPSHandler(
                context=ssl.create_default_context(cafile=ca_cert)
            )
        )
    return urllib.request.build_opener(*handlers)


def _read_client_line(process, timeout):
    ready, _, _ = select.select([process.stdout], [], [], timeout)
    if not ready:
        raise BridgeError(504, "he_client_timeout", "Le client CKKS a dépassé le délai autorisé.")
    return process.stdout.readline()


def authenticate_backend(payload, server_url, ca_cert=None):
    credentials = validate_login_payload(payload)
    opener = build_opener(ca_cert)
    try:
        health = check_backend(opener, server_url)
        if health.get("inference_ready") is not True:
            raise BridgeError(
                503,
                "he_model_not_configured",
                health.get(
                    "message",
                    "Aucun modèle n’est configuré ; l’inférence est désactivée.",
                ),
            )
        login = post_json(opener, f"{server_url}/api/auth/login", credentials)
    except BackendError as error:
        raise BridgeError(error.status, error.code or "backend_error", str(error).split(": ", 1)[-1]) from error
    except RuntimeError as error:
        raise BridgeError(503, "backend_unavailable", str(error)) from error
    user = login.get("user", {})
    if user.get("must_change_password"):
        raise BridgeError(
            403,
            "password_change_required",
            "Changez votre mot de passe provisoire dans la page de connexion avant de continuer.",
        )
    if user.get("role") not in INFERENCE_ROLES:
        raise BridgeError(403, "forbidden", "Votre rôle ne peut pas lancer une inférence.")
    csrf_token = login.get("csrf_token")
    if not isinstance(csrf_token, str) or not csrf_token:
        raise BridgeError(502, "invalid_login_response", "Le backend n’a pas fourni de jeton CSRF.")
    return {"opener": opener, "csrf_token": csrf_token, "user": user}


def perform_inference(payload, server_url, ca_cert=None, client_session=None):
    request = validate_inference_payload(payload)
    session = client_session or authenticate_backend(payload, server_url, ca_cert)
    opener = session["opener"]
    csrf_token = session["csrf_token"]

    try:
        process = subprocess.Popen(
            [str(CLIENT_PATH)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
    except OSError as error:
        raise BridgeError(
            503, "he_client_unavailable", "Le client C++ CKKS est absent ou ne peut pas démarrer."
        ) from error

    try:
        process.stdin.write(f"FEATURES\t{','.join(request['features'])}\n")
        process.stdin.flush()
        request_line = _read_client_line(process, CLIENT_TIMEOUT_SECONDS)
        if not request_line.startswith("REQUEST\t"):
            process.wait(timeout=5)
            diagnostic = process.stderr.read().strip()
            raise BridgeError(
                502,
                "he_encryption_failed",
                diagnostic or "Le client C++ n’a pas pu chiffrer les caractéristiques.",
            )

        encrypted_response = post_json(
            opener,
            f"{server_url}/api/he/infer",
            {
                "request_b64": request_line.rstrip("\r\n").split("\t", 1)[1],
                **(
                    {"patient_pseudonym": request["patient_pseudonym"]}
                    if request["patient_pseudonym"]
                    else {}
                ),
            },
            csrf_token,
        )
        result_b64 = encrypted_response.get("encrypted_result_b64")
        if not isinstance(result_b64, str) or not result_b64:
            raise BridgeError(502, "invalid_he_response", "Le backend n’a pas renvoyé un résultat chiffré.")
        process.stdin.write(f"RESPONSE\t{result_b64}\n")
        process.stdin.close()
        process.stdin = None

        result_line = _read_client_line(process, CLIENT_TIMEOUT_SECONDS)
        process.wait(timeout=5)
        remainder = process.stdout.read()
        diagnostic = process.stderr.read().strip()
        if process.returncode != 0:
            raise BridgeError(
                502,
                "he_decryption_failed",
                diagnostic or "Le client C++ n’a pas pu déchiffrer le résultat.",
            )
        if not result_line.startswith("RESULT\t") or remainder:
            raise BridgeError(502, "invalid_he_result", "Le client C++ a renvoyé un résultat invalide.")
        try:
            probability = float(result_line.rstrip("\r\n").split("\t", 1)[1])
        except (IndexError, ValueError) as error:
            raise BridgeError(502, "invalid_he_result", "Le résultat déchiffré est invalide.") from error
        if not math.isfinite(probability) or not 0 <= probability <= 1:
            raise BridgeError(502, "invalid_he_result", "Le résultat déchiffré est hors limites.")
        return {
            "probability": probability,
            "analysis_id": encrypted_response.get("analysis_id"),
        }
    except BackendError as error:
        raise BridgeError(
            error.status, error.code or "backend_error", str(error).split(": ", 1)[-1]
        ) from error
    except subprocess.TimeoutExpired as error:
        raise BridgeError(504, "he_client_timeout", "Le client CKKS ne s’est pas arrêté à temps.") from error
    finally:
        if process.stdin and not process.stdin.closed:
            process.stdin.close()
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()
        process.stderr.close()


class InferenceBridgeHandler(BaseHTTPRequestHandler):
    server_version = "MedHEInferenceClient"
    sys_version = ""

    def _send_bytes(self, status, body, content_type, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self'; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status, payload, headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", headers)

    def _read_json(self):
        if self.headers.get_content_type() != "application/json":
            raise BridgeError(415, "invalid_content_type", "Le contenu doit être au format JSON.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise BridgeError(400, "invalid_request", "Taille de requête invalide.") from error
        if not 0 < length <= MAX_BODY_BYTES:
            raise BridgeError(413, "request_too_large", "La requête est trop volumineuse.")
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise BridgeError(400, "invalid_request", "La requête JSON est invalide.") from error
        if not isinstance(payload, dict):
            raise BridgeError(400, "invalid_request", "La requête JSON doit être un objet.")
        return payload

    def _validate_host(self):
        host_header = self.headers.get("Host", "")
        try:
            parsed = urllib.parse.urlsplit(f"//{host_header}")
            host = parsed.hostname
            port = parsed.port
            is_loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except (ValueError, TypeError):
            is_loopback = False
            port = None
        if not is_loopback or port != self.server.server_address[1]:
            raise BridgeError(403, "invalid_host", "Nom d’hôte refusé.")
        return f"http://{host_header}"

    def _bridge_session(self):
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError as error:
            raise BridgeError(401, "authentication_required", "Connectez-vous pour continuer.") from error
        morsel = cookie.get("medhe_local_session")
        if morsel is None:
            raise BridgeError(401, "authentication_required", "Connectez-vous pour continuer.")
        session_key = hashlib.sha256(morsel.value.encode("ascii", errors="ignore")).hexdigest()
        with self.server.session_lock:
            session = self.server.bridge_sessions.get(session_key)
            if session is not None and session["expires_at"] <= time.time():
                self.server.bridge_sessions.pop(session_key, None)
                session = None
        if session is None:
            raise BridgeError(401, "authentication_required", "Votre session locale a expiré. Reconnectez-vous.")
        request = urllib.request.Request(
            f"{self.server.backend_url}/api/auth/me",
            headers={"Accept": "application/json"},
        )
        try:
            with session["opener"].open(request, timeout=5) as response:
                body = json.loads(response.read())
        except urllib.error.HTTPError as error:
            if error.code == 401:
                with self.server.session_lock:
                    self.server.bridge_sessions.pop(session_key, None)
                raise BridgeError(401, "authentication_required", "Votre session a expiré. Reconnectez-vous.") from error
            raise BridgeError(503, "backend_unavailable", "La session du backend ne peut pas être vérifiée.") from error
        except (urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError) as error:
            raise BridgeError(503, "backend_unavailable", "La session du backend ne peut pas être vérifiée.") from error
        user = body.get("user", {})
        if user.get("must_change_password") or user.get("role") not in INFERENCE_ROLES:
            with self.server.session_lock:
                self.server.bridge_sessions.pop(session_key, None)
            raise BridgeError(403, "forbidden", "Votre rôle ne permet pas cette fonction.")
        session["user"] = user
        session["csrf_token"] = body.get("csrf_token", session["csrf_token"])
        return session

    def do_GET(self):
        try:
            self._validate_host()
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/health":
                try:
                    backend_health = check_backend(
                        self.server.opener_factory(), self.server.backend_url
                    )
                    client_ready = CLIENT_PATH.is_file()
                    inference_ready = (
                        client_ready and backend_health.get("inference_ready") is True
                    )
                    message = backend_health.get("message")
                    if not client_ready:
                        message = "Le client C++ CKKS n’est pas compilé."
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "client_ready": client_ready,
                            "inference_ready": inference_ready,
                            "message": message,
                            "features": backend_health.get("features", []),
                        },
                    )
                except RuntimeError as error:
                    self._send_json(503, {"ok": False, "message": str(error)})
                return
            if path == "/api/session":
                try:
                    session = self._bridge_session()
                except BridgeError as error:
                    if error.status != 401:
                        raise
                    self._send_json(200, {"authenticated": False})
                    return
                self._send_json(
                    200,
                    {
                        "authenticated": True,
                        "user": {
                            "display_name": session["user"].get("display_name", ""),
                            "role": session["user"].get("role", ""),
                        }
                    },
                )
                return
            files = {
                "/": WEB_ROOT / "inference.html",
                "/inference.html": WEB_ROOT / "inference.html",
                "/inference.js": WEB_ROOT / "inference.js",
                "/styles.css": WEB_ROOT / "styles.css",
                "/favicon.svg": ROOT / "favicon.svg",
            }
            target = files.get(path)
            if target is None or not target.is_file():
                self._send_json(404, {"error": "not_found", "message": "Ressource introuvable."})
                return
            mime_type = "image/svg+xml" if target.suffix == ".svg" else (
                "text/javascript" if target.suffix == ".js" else (
                    "text/html" if target.suffix == ".html" else "text/css"
                )
            )
            self._send_bytes(200, target.read_bytes(), f"{mime_type}; charset=utf-8")
        except BridgeError as error:
            self._send_json(error.status, {"error": error.code, "message": str(error)})

    def do_POST(self):
        try:
            origin = self._validate_host()
            if self.headers.get("Origin") != origin:
                raise BridgeError(403, "origin_denied", "Requête inter-origines refusée.")
            if self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
                raise BridgeError(403, "origin_denied", "Requête inter-origines refusée.")
            path = urllib.parse.urlsplit(self.path).path
            if path not in {"/api/login", "/api/logout", "/api/infer"}:
                raise BridgeError(404, "not_found", "Ressource introuvable.")
            payload = self._read_json()
            if path == "/api/login":
                session = authenticate_backend(
                    payload, self.server.backend_url, self.server.ca_cert
                )
                token = secrets.token_urlsafe(32)
                session_key = hashlib.sha256(token.encode("ascii")).hexdigest()
                session["expires_at"] = time.time() + BRIDGE_SESSION_TTL
                with self.server.session_lock:
                    for key, stored in list(self.server.bridge_sessions.items()):
                        if stored["expires_at"] <= time.time():
                            self.server.bridge_sessions.pop(key, None)
                    self.server.bridge_sessions[session_key] = session
                self._send_json(
                    200,
                    {
                        "user": {
                            "display_name": session["user"].get("display_name", ""),
                            "role": session["user"].get("role", ""),
                        }
                    },
                    {
                        "Set-Cookie": (
                            f"medhe_local_session={token}; Path=/; HttpOnly; "
                            f"SameSite=Strict; Max-Age={BRIDGE_SESSION_TTL}"
                        )
                    },
                )
                return
            if path == "/api/logout":
                session = self._bridge_session()
                request = urllib.request.Request(
                    f"{self.server.backend_url}/api/auth/logout",
                    data=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "X-CSRF-Token": session["csrf_token"],
                    },
                    method="POST",
                )
                try:
                    with session["opener"].open(request, timeout=5) as response:
                        response.read()
                except urllib.error.HTTPError as error:
                    if error.code not in {401, 403}:
                        raise BridgeError(503, "backend_logout_failed", "La session du backend n’a pas pu être fermée.") from error
                except urllib.error.URLError as error:
                    raise BridgeError(503, "backend_unavailable", "Le backend ne répond pas pour fermer la session.") from error
                with self.server.session_lock:
                    for key, stored in list(self.server.bridge_sessions.items()):
                        if stored is session:
                            self.server.bridge_sessions.pop(key, None)
                            break
                self._send_json(
                    200,
                    {"ok": True},
                    {
                        "Set-Cookie": (
                            "medhe_local_session=; Path=/; HttpOnly; "
                            "SameSite=Strict; Max-Age=0"
                        )
                    },
                )
                return
            session = self._bridge_session()
            result = perform_inference(
                payload,
                self.server.backend_url,
                self.server.ca_cert,
                session,
            )
            self._send_json(200, result)
        except BridgeError as error:
            self._send_json(error.status, {"error": error.code, "message": str(error)})
        except (OSError, RuntimeError) as error:
            self._send_json(502, {"error": "inference_failed", "message": str(error)})

    def log_message(self, format_string, *args):
        # Do not log request content or credentials.
        sys.stderr.write(f"MedHE inference bridge: {self.address_string()} {args[1]}\n")


def run_server(port, backend_url, ca_cert=None):
    server = ThreadingHTTPServer(("127.0.0.1", port), InferenceBridgeHandler)
    server.daemon_threads = True
    server.backend_url = backend_url
    server.ca_cert = ca_cert
    server.opener_factory = lambda: build_opener(ca_cert)
    server.bridge_sessions = {}
    server.session_lock = threading.Lock()
    print(f"Interface d’inférence privée disponible sur http://127.0.0.1:{port}/")
    print("Compagnon local uniquement : Ctrl+C pour arrêter.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du compagnon local.")
    finally:
        server.server_close()


def main():
    parser = argparse.ArgumentParser(
        description="Compagnon local pour le chiffrement/déchiffrement CKKS depuis l’interface web."
    )
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--server", type=validate_server_url, default="http://127.0.0.1:8765")
    parser.add_argument("--ca-cert", type=Path)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("--port doit être compris entre 1024 et 65535.")
    if args.ca_cert and urllib.parse.urlsplit(args.server).scheme != "https":
        parser.error("--ca-cert ne peut être utilisé qu’avec une URL HTTPS.")
    if args.ca_cert and not args.ca_cert.is_file():
        parser.error("Le certificat CA indiqué est introuvable.")
    if not CLIENT_PATH.is_file():
        parser.error(
            f"Client C++ introuvable : {CLIENT_PATH}. Compilez avec `cmake --build build`."
        )
    run_server(args.port, args.server, args.ca_cert)


if __name__ == "__main__":
    main()
