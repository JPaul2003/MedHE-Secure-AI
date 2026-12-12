import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

from scripts.inference_bridge import (
    BridgeError,
    InferenceBridgeHandler,
    authenticate_backend,
    validate_inference_payload,
)


class InferenceBridgeTests(unittest.TestCase):
    def test_accepts_two_normalized_numeric_features(self):
        payload = validate_inference_payload(
            {
                "features": ["-1", "0.75"],
            }
        )
        self.assertEqual(payload["features"], ["-1", "0.75"])
        self.assertEqual(payload["patient_pseudonym"], "")

    def test_rejects_invalid_features_and_patient_pseudonyms(self):
        base = {
            "features": ["0", "0"],
        }
        for invalid_features in (["NaN", "0"], ["1.01", "0"], [True, "0"], ["0"]):
            with self.subTest(features=invalid_features):
                with self.assertRaises(BridgeError):
                    validate_inference_payload({**base, "features": invalid_features})
        with self.assertRaises(BridgeError):
            validate_inference_payload(
                {**base, "patient_pseudonym": "patient-name"}
            )

    def test_rejects_cross_origin_post_before_running_inference(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), InferenceBridgeHandler)
        server.backend_url = ""
        server.ca_cert = None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = http.client.HTTPConnection(*server.server_address, timeout=5)
            body = json.dumps({"email": "demo", "password": "secret", "features": [0, 0]})
            connection.request(
                "POST",
                "/api/infer",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Origin": "http://attacker.example",
                },
            )
            response = connection.getresponse()
            payload = json.loads(response.read())
            connection.close()
            self.assertEqual(response.status, 403)
            self.assertEqual(payload["error"], "origin_denied")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_inference_requires_an_authenticated_local_session(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), InferenceBridgeHandler)
        server.backend_url = ""
        server.ca_cert = None
        server.bridge_sessions = {}
        server.session_lock = threading.Lock()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = http.client.HTTPConnection(*server.server_address, timeout=5)
            origin = f"http://127.0.0.1:{server.server_address[1]}"
            connection.request("GET", "/api/session")
            response = connection.getresponse()
            payload = json.loads(response.read())
            self.assertEqual(response.status, 200)
            self.assertFalse(payload["authenticated"])

            body = json.dumps({"features": [0, 0]})
            connection.request(
                "POST",
                "/api/infer",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Origin": origin,
                    "Sec-Fetch-Site": "same-origin",
                },
            )
            response = connection.getresponse()
            payload = json.loads(response.read())
            self.assertEqual(response.status, 401)
            self.assertEqual(payload["error"], "authentication_required")
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    @mock.patch("scripts.inference_bridge.post_json")
    @mock.patch("scripts.inference_bridge.check_backend")
    def test_auditors_cannot_authenticate_to_the_inference_client(
        self, check_backend, post_json
    ):
        check_backend.return_value = {"inference_ready": True}
        post_json.return_value = {
            "user": {"role": "auditor", "must_change_password": False},
            "csrf_token": "test-csrf",
        }
        with self.assertRaises(BridgeError) as error:
            authenticate_backend(
                {
                    "email": "auditor@example.test",
                    "password": "valid-password",
                },
                "http://127.0.0.1:8765",
            )
        self.assertEqual(error.exception.status, 403)
        self.assertEqual(error.exception.code, "forbidden")
        check_backend.assert_called_once()


if __name__ == "__main__":
    unittest.main()
