import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import sqlite3
import ssl
import struct
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend import app


class BackendIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "auth.sqlite3"
        app.create_initial_admin(
            "admin@example.test",
            "Test Admin",
            "a-long-test-password-2026",
            self.database_path,
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), app.MedHEHandler)
        self.server.database_path = self.database_path
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.cookie = ""
        self.csrf_token = ""
        self.last_body = b""

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temporary_directory.cleanup()

    def request(self, method, path, payload=None, csrf=True):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload)
        if self.cookie:
            headers["Cookie"] = self.cookie
        if csrf and self.csrf_token:
            headers["X-CSRF-Token"] = self.csrf_token
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        response_body = response.read()
        self.last_body = response_body
        response_headers = dict(response.getheaders())
        if "Set-Cookie" in response_headers:
            self.cookie = response_headers["Set-Cookie"].split(";", 1)[0]
        connection.close()
        is_json = "application/json" in response_headers.get("Content-Type", "")
        parsed_body = json.loads(response_body) if response_body and is_json else None
        if parsed_body and parsed_body.get("csrf_token"):
            self.csrf_token = parsed_body["csrf_token"]
        return response.status, response_headers, parsed_body

    def login(self, email="admin@example.test", password="a-long-test-password-2026"):
        return self.request(
            "POST",
            "/api/auth/login",
            {"email": email, "password": password},
            csrf=False,
        )

    @staticmethod
    def totp_code(secret):
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
        counter = int(time.time() // 30)
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        number = int.from_bytes(digest[digest[-1] & 15 :][:4], "big") & 0x7FFFFFFF
        return f"{number % 1_000_000:06d}"

    def test_api_denies_anonymous_access_and_serves_web_root(self):
        status, _, body = self.request("GET", "/api/admin/users")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "authentication_required")

        status, headers, _ = self.request("GET", "/")
        self.assertEqual(status, 302)
        self.assertEqual(headers["Location"], "/web/index.html")

        status, _, body = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertFalse(body["model_configured"])
        self.assertFalse(body["inference_ready"])

        status, _, _ = self.request("GET", "/CMakeLists.txt")
        self.assertEqual(status, 404)

    def test_protected_pages_require_login_and_follow_role_permissions(self):
        status, headers, _ = self.request("GET", "/web/patients.html")
        self.assertEqual(status, 302)
        self.assertEqual(
            headers["Location"],
            "/web/auth.html?next=%2Fweb%2Fpatients.html",
        )

        with app.database(self.database_path) as connection:
            app.insert_user(
                connection,
                "Test Auditor",
                "auditor@example.test",
                "auditor",
                "auditor-test-password-2026",
                False,
            )

        self.login()
        for page in (
            "dashboard.html",
            "users.html",
            "patients.html",
            "security.html",
            "reports.html",
        ):
            with self.subTest(role="admin", page=page):
                status, _, _ = self.request("GET", f"/web/{page}")
                self.assertEqual(status, 200)

        self.request("POST", "/api/auth/logout")
        self.cookie = ""
        self.csrf_token = ""
        status, _, auditor = self.login(
            "auditor@example.test",
            "auditor-test-password-2026",
        )
        self.assertEqual(status, 200)
        self.assertEqual(auditor["user"]["role"], "auditor")

        for page in ("users.html", "reports.html", "security.html"):
            with self.subTest(role="auditor", page=page):
                status, _, _ = self.request("GET", f"/web/{page}")
                self.assertEqual(status, 200)
        for page in ("patients.html", "results.html", "inference.html"):
            with self.subTest(role="auditor", page=page):
                status, headers, _ = self.request("GET", f"/web/{page}")
                self.assertEqual(status, 302)
                self.assertEqual(headers["Location"], "/web/dashboard.html?denied=1")

        role_password = "role-test-password-2026"
        with app.database(self.database_path) as connection:
            for role in ("doctor", "researcher", "client"):
                app.insert_user(
                    connection,
                    role.title(),
                    f"{role}@example.test",
                    role,
                    role_password,
                    False,
                )
        role_pages = {
            "doctor": (
                {"patients.html", "security.html", "inference.html"},
                {"reports.html", "results.html"},
            ),
            "researcher": (
                {"patients.html", "security.html", "results.html", "inference.html"},
                {"reports.html", "users.html"},
            ),
            "client": (
                {"patients.html", "security.html", "inference.html"},
                {"reports.html", "results.html", "users.html"},
            ),
        }
        for role, (allowed_pages, denied_pages) in role_pages.items():
            self.request("POST", "/api/auth/logout")
            self.cookie = ""
            self.csrf_token = ""
            status, _, _ = self.login(f"{role}@example.test", role_password)
            self.assertEqual(status, 200)
            for page in allowed_pages:
                with self.subTest(role=role, page=page, access="allowed"):
                    status, headers, _ = self.request("GET", f"/web/{page}")
                    if page == "results.html":
                        self.assertEqual(status, 200)
                    elif page == "inference.html":
                        self.assertEqual(status, 302)
                        self.assertEqual(headers["Location"], "http://127.0.0.1:8766/")
                    else:
                        self.assertEqual(status, 200, headers.get("Location"))
            for page in denied_pages:
                with self.subTest(role=role, page=page, access="denied"):
                    status, headers, _ = self.request("GET", f"/web/{page}")
                    self.assertEqual(status, 302)
                    self.assertEqual(headers["Location"], "/web/dashboard.html?denied=1")

    def test_admin_login_creates_user_and_enforces_csrf(self):
        status, _, body = self.login()
        self.assertEqual(status, 200)
        self.assertEqual(body["user"]["role"], "admin")
        self.assertNotIn("password_hash", body["user"])

        payload = {
            "display_name": "Research User",
            "email": "researcher@example.test",
            "role": "researcher",
        }
        status, _, body = self.request(
            "POST", "/api/admin/users", payload, csrf=False
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "csrf_failed")

        status, _, body = self.request("POST", "/api/admin/users", payload)
        self.assertEqual(status, 201)
        self.assertEqual(body["user"]["role"], "researcher")
        self.assertTrue(body["user"]["must_change_password"])
        self.assertGreaterEqual(len(body["temporary_password"]), 24)
        self.assertNotIn("password_hash", body["user"])
        created_user_id = body["user"]["id"]

        status, _, body = self.request("GET", "/api/admin/users")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["users"]), 2)
        status, _, updated = self.request(
            "PATCH",
            f"/api/admin/users/{created_user_id}",
            {"role": "doctor"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(updated["user"]["role"], "doctor")
        status, _, updated = self.request(
            "PATCH",
            f"/api/admin/users/{created_user_id}",
            {"is_active": False},
        )
        self.assertEqual(status, 200)
        self.assertFalse(updated["user"]["is_active"])

        status, _, _ = self.request("POST", "/api/auth/logout")
        self.assertEqual(status, 204)
        status, _, body = self.request("GET", "/api/auth/me")
        self.assertEqual(status, 401)

    def test_temporary_password_requires_change_before_regular_use(self):
        self.login()
        status, _, created = self.request(
            "POST",
            "/api/admin/users",
            {
                "display_name": "New Admin",
                "email": "newadmin@example.test",
                "role": "admin",
            },
        )
        self.assertEqual(status, 201)

        self.cookie = ""
        self.csrf_token = ""
        status, _, login_body = self.login(
            "newadmin@example.test", created["temporary_password"]
        )
        self.assertEqual(status, 200)
        self.assertTrue(login_body["user"]["must_change_password"])
        csrf = login_body["csrf_token"]
        self.csrf_token = ""
        status, _, _ = self.request(
            "GET", "/api/auth/me", csrf=False
        )
        self.assertEqual(status, 200)
        status, _, body = self.request("GET", "/api/admin/users", csrf=False)
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "password_change_required")

        self.csrf_token = csrf
        status, _, changed = self.request(
            "POST",
            "/api/auth/change-password",
            {
                "current_password": created["temporary_password"],
                "new_password": "a-new-long-password-2026",
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(changed["ok"])
        status, _, me = self.request("GET", "/api/auth/me")
        self.assertEqual(status, 200)
        self.assertFalse(me["user"]["must_change_password"])
        status, _, users = self.request("GET", "/api/admin/users")
        self.assertEqual(status, 200)
        self.assertEqual(len(users["users"]), 2)

    def test_failed_logins_are_locked_and_roles_are_enforced(self):
        for attempt in range(app.LOCKOUT_THRESHOLD):
            status, _, _ = self.request(
                "POST",
                "/api/auth/login",
                {"email": "missing@example.test", "password": "incorrect-password"},
                csrf=False,
            )
        self.assertEqual(status, 429)

        with app.database(self.database_path) as connection:
            app.insert_user(
                connection,
                "Doctor User",
                "doctor@example.test",
                "doctor",
                "doctor-long-password-2026",
                False,
            )

        self.cookie = ""
        self.csrf_token = ""
        status, _, doctor_login = self.login(
            "doctor@example.test", "doctor-long-password-2026"
        )
        self.assertEqual(status, 200)
        self.csrf_token = doctor_login["csrf_token"]
        status, _, body = self.request("GET", "/api/admin/users")
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "forbidden")

    def test_cannot_remove_the_last_active_administrator(self):
        self.login()
        status, _, body = self.request(
            "PATCH",
            "/api/admin/users/1",
            {"is_active": False},
        )
        self.assertEqual(status, 409)
        self.assertEqual(body["error"], "last_admin")

    def test_encrypted_inference_requires_session_csrf_and_valid_payload(self):
        status, _, body = self.request(
            "POST",
            "/api/he/infer",
            {"request_b64": "%%%"},
            csrf=False,
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "authentication_required")

        self.login()
        status, _, body = self.request(
            "POST",
            "/api/he/infer",
            {"request_b64": "%%%"},
            csrf=False,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "csrf_failed")

        status, _, body = self.request(
            "POST",
            "/api/he/infer",
            {"request_b64": "%%%"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_encrypted_request")
        with app.database(self.database_path) as connection:
            event = connection.execute(
                """SELECT action, success FROM audit_log
                   WHERE action = 'he_inference' ORDER BY id DESC LIMIT 1"""
            ).fetchone()
        self.assertEqual(tuple(event), ("he_inference", 0))

    def test_auditor_cannot_run_encrypted_inference(self):
        with app.database(self.database_path) as connection:
            app.insert_user(
                connection,
                "Audit User",
                "auditor@example.test",
                "auditor",
                "auditor-long-password-2026",
                False,
            )
        self.login("auditor@example.test", "auditor-long-password-2026")
        status, _, body = self.request(
            "POST",
            "/api/he/infer",
            {"request_b64": "%%%"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "forbidden")

    def test_authenticated_encrypted_inference_passes_only_wire_bytes_to_cpp(self):
        self.login()
        evaluation_keys = b"evaluation-keys"
        ciphertext = b"encrypted-features"
        wire_request = (
            b"MEDHE01\0"
            + (2).to_bytes(4, "big")
            + len(evaluation_keys).to_bytes(4, "big")
            + len(ciphertext).to_bytes(4, "big")
            + evaluation_keys
            + ciphertext
        )
        encrypted_result = b"encrypted-result"
        completed = mock.Mock(returncode=0, stdout=encrypted_result, stderr=b"")
        model_config_path = Path(self.temporary_directory.name) / "model.conf"
        model_config_path.write_text(
            "MEDHE-LOGISTIC-MODEL-V1\nfeatures=variable A,variable B\n"
            "weights=0.1,-0.1\nbias=0\n",
            encoding="utf-8",
        )
        with mock.patch("backend.app.subprocess.run", return_value=completed) as run_cpp, mock.patch.object(
            app, "HE_MODEL_CONFIG_PATH", model_config_path
        ):
            status, _, body = self.request(
                "POST",
                "/api/he/infer",
                {"request_b64": base64.b64encode(wire_request).decode("ascii")},
            )

        self.assertEqual(status, 200)
        self.assertEqual(
            base64.b64decode(body["encrypted_result_b64"], validate=True),
            encrypted_result,
        )
        self.assertEqual(
            run_cpp.call_args.args,
            ([str(app.HE_SERVER_PATH), str(model_config_path)],),
        )
        self.assertEqual(run_cpp.call_args.kwargs["input"], wire_request)
        with app.database(self.database_path) as connection:
            event = connection.execute(
                """SELECT action, success FROM audit_log
                   WHERE action = 'he_inference' ORDER BY id DESC LIMIT 1"""
            ).fetchone()
        self.assertEqual(tuple(event), ("he_inference", 1))

    def test_totp_setup_encrypts_secret_and_requires_code_at_login(self):
        self.login()
        status, _, body = self.request("GET", "/api/auth/2fa/status")
        self.assertEqual(status, 200)
        self.assertFalse(body["enabled"])

        status, _, setup = self.request(
            "POST",
            "/api/auth/2fa/setup",
            {"password": "a-long-test-password-2026"},
        )
        self.assertEqual(status, 200)
        self.assertIn("otpauth://totp/", setup["otpauth_uri"])
        with app.database(self.database_path) as connection:
            encrypted_secret = connection.execute(
                "SELECT totp_pending_secret FROM users WHERE email = ?",
                ("admin@example.test",),
            ).fetchone()[0]
        self.assertNotEqual(encrypted_secret, setup["secret"].encode("ascii"))
        self.assertEqual(
            app.totp_fernet(self.database_path).decrypt(encrypted_secret).decode("ascii"),
            setup["secret"],
        )

        status, _, enabled = self.request(
            "POST",
            "/api/auth/2fa/enable",
            {"code": self.totp_code(setup["secret"])},
        )
        self.assertEqual(status, 200)
        self.assertTrue(enabled["enabled"])
        self.request("POST", "/api/auth/logout")
        self.cookie = ""
        self.csrf_token = ""

        status, _, body = self.login()
        self.assertEqual(status, 428)
        self.assertEqual(body["error"], "two_factor_required")
        status, _, body = self.request(
            "POST",
            "/api/auth/login",
            {
                "email": "admin@example.test",
                "password": "a-long-test-password-2026",
                "totp_code": self.totp_code(setup["secret"]),
            },
            csrf=False,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["user"]["role"], "admin")
        status, _, disabled = self.request(
            "POST",
            "/api/auth/2fa/disable",
            {
                "password": "a-long-test-password-2026",
                "code": self.totp_code(setup["secret"]),
            },
        )
        self.assertEqual(status, 200)
        self.assertFalse(disabled["enabled"])

    def test_pseudonymous_patient_history_and_reports_store_only_ciphertexts(self):
        self.login()
        status, _, body = self.request("POST", "/api/patients", {})
        self.assertEqual(status, 201)
        pseudonym = body["patient"]["pseudonym"]
        self.assertRegex(pseudonym, r"^PAT-[0-9A-F]{16}$")

        status, _, invalid = self.request(
            "POST", "/api/patients", {"name": "Not accepted"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(invalid["error"], "invalid_patient")

        evaluation_keys = b"private-evaluation-keys"
        ciphertext = b"encrypted-feature-values"
        wire_request = (
            b"MEDHE01\0"
            + (2).to_bytes(4, "big")
            + len(evaluation_keys).to_bytes(4, "big")
            + len(ciphertext).to_bytes(4, "big")
            + evaluation_keys
            + ciphertext
        )
        encrypted_result = b"encrypted-classification"
        model_config_path = Path(self.temporary_directory.name) / "model.conf"
        model_config_path.write_text(
            "MEDHE-LOGISTIC-MODEL-V1\nfeatures=variable A,variable B\n"
            "weights=0.1,-0.1\nbias=0\n",
            encoding="utf-8",
        )
        with mock.patch(
            "backend.app.subprocess.run",
            return_value=mock.Mock(returncode=0, stdout=encrypted_result, stderr=b""),
        ), mock.patch.object(app, "HE_MODEL_CONFIG_PATH", model_config_path):
            status, _, inference = self.request(
                "POST",
                "/api/he/infer",
                {
                    "request_b64": base64.b64encode(wire_request).decode("ascii"),
                    "patient_pseudonym": pseudonym,
                },
            )
        self.assertEqual(status, 200)
        self.assertIsInstance(inference["analysis_id"], int)
        with app.database(self.database_path) as connection:
            stored = connection.execute(
                """SELECT encrypted_input, encrypted_result FROM patient_analyses
                   WHERE id = ?""",
                (inference["analysis_id"],),
            ).fetchone()
        self.assertEqual(stored["encrypted_input"], ciphertext)
        self.assertNotIn(evaluation_keys, stored["encrypted_input"])
        self.assertEqual(stored["encrypted_result"], encrypted_result)

        status, _, history = self.request(
            "GET", f"/api/patients/{pseudonym}/analyses"
        )
        self.assertEqual(status, 200)
        self.assertFalse(history["analyses"][0]["result_available"])

        status, headers, report = self.request("GET", "/api/reports?format=json")
        self.assertEqual(status, 200)
        self.assertEqual(report["metrics"]["pseudonymous_records"], 1)
        self.assertEqual(report["metrics"]["encrypted_analyses"], 1)
        self.assertNotIn("benchmarks", report)
        self.assertNotIn("admin@example.test", self.last_body.decode("utf-8"))
        self.assertIn("application/json", headers["Content-Type"])

        status, headers, _ = self.request("GET", "/api/reports?format=csv")
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers["Content-Type"])
        self.assertIn(b"encrypted_analyses,1", self.last_body)
        self.assertNotIn(b"benchmark_", self.last_body)

        status, headers, _ = self.request("GET", "/api/reports?format=pdf")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/pdf")
        self.assertTrue(self.last_body.startswith(b"%PDF-"))

    def test_encrypted_inference_is_disabled_without_model_configuration(self):
        self.login()
        wire_request = (
            b"MEDHE01\0"
            + (2).to_bytes(4, "big")
            + (1).to_bytes(4, "big")
            + (1).to_bytes(4, "big")
            + b"k"
            + b"c"
        )
        invalid_model_path = Path(self.temporary_directory.name) / "invalid-model.conf"
        invalid_model_path.write_text("invalid\n", encoding="utf-8")
        for configured_path in (None, invalid_model_path):
            with self.subTest(model_path=configured_path), mock.patch.object(
                app, "HE_MODEL_CONFIG_PATH", configured_path
            ):
                status, _, body = self.request(
                    "POST",
                    "/api/he/infer",
                    {"request_b64": base64.b64encode(wire_request).decode("ascii")},
                )
                self.assertEqual(status, 503)
                self.assertEqual(body["error"], "he_model_not_configured")

    def test_tls_mode_requires_https_origin_and_sets_secure_cookie(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .sign(private_key, hashes.SHA256())
        )
        certificate_path = Path(self.temporary_directory.name) / "tls-cert.pem"
        key_path = Path(self.temporary_directory.name) / "tls-key.pem"
        certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), app.MedHEHandler)
        self.server.database_path = self.database_path
        self.server.is_tls = True
        context = app.create_tls_context(certificate_path, key_path)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

        https_origin = f"https://127.0.0.1:{self.port}"
        client_context = ssl.create_default_context(cafile=str(certificate_path))
        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.port, context=client_context, timeout=10
        )
        body = json.dumps(
            {
                "email": "admin@example.test",
                "password": "a-long-test-password-2026",
            }
        )
        connection.request(
            "POST",
            "/api/auth/login",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{self.port}",
            },
        )
        response = connection.getresponse()
        self.assertEqual(response.status, 403)
        self.assertEqual(json.loads(response.read())["error"], "invalid_origin")
        connection.close()

        connection = http.client.HTTPSConnection(
            "127.0.0.1", self.port, context=client_context, timeout=10
        )
        connection.request(
            "POST",
            "/api/auth/login",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Origin": https_origin,
            },
        )
        response = connection.getresponse()
        headers = dict(response.getheaders())
        self.assertEqual(response.status, 200)
        self.assertIn("; Secure", headers["Set-Cookie"])
        self.assertIn("Strict-Transport-Security", headers)

    def test_existing_database_migration_adds_two_factor_columns(self):
        legacy_path = Path(self.temporary_directory.name) / "legacy.sqlite3"
        with sqlite3.connect(legacy_path) as connection:
            connection.execute(
                """CREATE TABLE users (
                   id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE,
                   display_name TEXT NOT NULL, role TEXT NOT NULL,
                   password_salt BLOB NOT NULL, password_hash BLOB NOT NULL,
                   password_iterations INTEGER NOT NULL, is_active INTEGER NOT NULL,
                   must_change_password INTEGER NOT NULL, created_at INTEGER NOT NULL,
                   last_login_at INTEGER)"""
            )
            connection.execute(
                """INSERT INTO users
                   (email, display_name, role, password_salt, password_hash,
                    password_iterations, is_active, must_change_password, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "legacy@example.test",
                    "Legacy User",
                    "admin",
                    b"salt",
                    b"hash",
                    1,
                    1,
                    0,
                    1,
                ),
            )

        app.initialize_database(legacy_path)
        with app.database(legacy_path) as connection:
            columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(users)")
            }
            user = connection.execute(
                "SELECT email FROM users WHERE id = 1"
            ).fetchone()
        self.assertIn("totp_secret", columns)
        self.assertIn("totp_pending_secret", columns)
        self.assertEqual(user["email"], "legacy@example.test")

    def test_patient_visibility_and_report_permissions_are_role_scoped(self):
        self.login()
        status, _, created = self.request("POST", "/api/patients", {})
        self.assertEqual(status, 201)
        pseudonym = created["patient"]["pseudonym"]
        with app.database(self.database_path) as connection:
            app.insert_user(
                connection,
                "Research User",
                "researcher@example.test",
                "researcher",
                "research-long-password-2026",
                False,
            )

        self.cookie = ""
        self.csrf_token = ""
        self.login("researcher@example.test", "research-long-password-2026")
        status, _, patients = self.request("GET", "/api/patients")
        self.assertEqual(status, 200)
        self.assertEqual(patients["patients"], [])
        status, _, history = self.request(
            "GET", f"/api/patients/{pseudonym}/analyses"
        )
        self.assertEqual(status, 404)
        self.assertEqual(history["error"], "patient_not_found")
        status, _, report = self.request("GET", "/api/reports?format=json")
        self.assertEqual(status, 403)
        self.assertEqual(report["error"], "forbidden")
        connection.close()


if __name__ == "__main__":
    unittest.main()
