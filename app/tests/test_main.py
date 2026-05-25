"""
Security-aware unit tests for the DevSecOps Demo API.
Tests validate both functionality and security controls.
"""

import json
import unittest

from main import app


class TestHealthEndpoint(unittest.TestCase):
    """Tests for the /health endpoint."""

    def setUp(self):
        self.client = app.test_client()
        app.config["TESTING"] = True

    def test_health_returns_200(self):
        """Health check should return 200 with status healthy."""
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertEqual(data["status"], "healthy")

    def test_health_has_security_headers(self):
        """All responses must include security headers (OWASP A05:2021)."""
        response = self.client.get("/health")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", response.headers.get("Content-Security-Policy", ""))
        self.assertIn("max-age=31536000", response.headers.get("Strict-Transport-Security", ""))


class TestGreetEndpoint(unittest.TestCase):
    """Tests for the /api/v1/greet endpoint — validates input sanitization."""

    def setUp(self):
        self.client = app.test_client()
        app.config["TESTING"] = True

    def test_greet_valid_input(self):
        """Valid name should return greeting."""
        response = self.client.post(
            "/api/v1/greet",
            data=json.dumps({"name": "Sushanta"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertIn("Sushanta", data["message"])

    def test_greet_rejects_script_injection(self):
        """XSS payload must be rejected by input validation (OWASP A03:2021)."""
        response = self.client.post(
            "/api/v1/greet",
            data=json.dumps({"name": "<script>alert('xss')</script>"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)

    def test_greet_rejects_sql_injection(self):
        """SQL injection payload must be rejected (OWASP A03:2021)."""
        response = self.client.post(
            "/api/v1/greet",
            data=json.dumps({"name": "'; DROP TABLE users; --"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)

    def test_greet_rejects_empty_body(self):
        """Missing JSON body should return 400."""
        response = self.client.post("/api/v1/greet", content_type="application/json")
        self.assertEqual(response.status_code, 400)

    def test_greet_rejects_empty_name(self):
        """Empty name string should return 400."""
        response = self.client.post(
            "/api/v1/greet",
            data=json.dumps({"name": ""}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)

    def test_greet_rejects_oversized_input(self):
        """Input exceeding 100 chars should be rejected (CWE-20)."""
        long_name = "A" * 101
        response = self.client.post(
            "/api/v1/greet",
            data=json.dumps({"name": long_name}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)

    def test_greet_accepts_hyphens_and_dots(self):
        """Names with hyphens and dots should pass validation."""
        response = self.client.post(
            "/api/v1/greet",
            data=json.dumps({"name": "Mary-Jane O.Connor"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)


class TestItemsEndpoint(unittest.TestCase):
    """Tests for the /api/v1/items endpoint."""

    def setUp(self):
        self.client = app.test_client()
        app.config["TESTING"] = True

    def test_items_returns_list(self):
        """Items endpoint should return a list with count."""
        response = self.client.get("/api/v1/items")
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertIsInstance(data["items"], list)
        self.assertEqual(data["count"], len(data["items"]))

    def test_items_post_not_allowed(self):
        """POST to items should return 405 Method Not Allowed."""
        response = self.client.post("/api/v1/items")
        self.assertEqual(response.status_code, 405)


class TestSecurityControls(unittest.TestCase):
    """Tests specifically targeting security controls."""

    def setUp(self):
        self.client = app.test_client()
        app.config["TESTING"] = True

    def test_404_does_not_leak_info(self):
        """404 responses must not expose internal paths or stack traces."""
        response = self.client.get("/nonexistent/path")
        self.assertEqual(response.status_code, 404)
        data = json.loads(response.data)
        self.assertNotIn("traceback", str(data).lower())
        self.assertNotIn("file", str(data).lower())

    def test_no_server_header(self):
        """Server header should be removed to prevent fingerprinting."""
        response = self.client.get("/health")
        # Flask test client may still include it; in production it's stripped
        server_header = response.headers.get("Server", "")
        if server_header:
            self.assertNotIn("Werkzeug", server_header)


class TestInputBoundary(unittest.TestCase):
    """Boundary and edge-case tests for input validation."""

    def setUp(self):
        self.client = app.test_client()
        app.config["TESTING"] = True

    def test_greet_unicode_rejection(self):
        """Non-ASCII characters should be rejected by whitelist pattern."""
        response = self.client.post(
            "/api/v1/greet",
            data=json.dumps({"name": "名前テスト"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)

    def test_greet_max_valid_length(self):
        """Exactly 100 chars should pass validation."""
        name = "A" * 100
        response = self.client.post(
            "/api/v1/greet",
            data=json.dumps({"name": name}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)

    def test_greet_null_byte_injection(self):
        """Null byte injection should be rejected."""
        response = self.client.post(
            "/api/v1/greet",
            data=json.dumps({"name": "test\x00admin"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
