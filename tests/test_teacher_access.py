import hashlib
import json
import time
import unittest
from unittest.mock import patch

from fastapi import HTTPException, Request, Response

from src import app as app_module


def password_hash(password: str) -> str:
    salt = b"test-salt-that-is-long-enough"
    iterations = app_module.PASSWORD_HASH_ITERATIONS
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def make_request(cookie: str = "") -> Request:
    headers = [(b"cookie", cookie.encode("ascii"))] if cookie else []
    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "headers": headers,
            "server": ("testserver", 80),
            "client": ("testclient", 123),
        }
    )


class TeacherAccessTests(unittest.TestCase):
    def setUp(self):
        app_module.sessions.clear()

    def tearDown(self):
        app_module.sessions.clear()

    def test_registration_routes_require_teacher_dependency(self):
        protected_paths = {
            "/activities/{activity_name}/signup",
            "/activities/{activity_name}/unregister",
        }
        protected_routes = [
            route
            for route in app_module.app.routes
            if getattr(route, "path", None) in protected_paths
        ]

        self.assertEqual(len(protected_routes), len(protected_paths))
        for route in protected_routes:
            self.assertIn(
                app_module.require_teacher,
                [dependency.dependency for dependency in route.dependencies],
            )

    def test_unauthenticated_requests_are_rejected(self):
        with self.assertRaises(HTTPException) as error:
            app_module.require_teacher(make_request())

        self.assertEqual(error.exception.status_code, 401)

    def test_expired_session_is_rejected(self):
        app_module.sessions["expired-token"] = ("teacher", time.time() - 1)

        with self.assertRaises(HTTPException) as error:
            app_module.require_teacher(
                make_request(f"{app_module.SESSION_COOKIE_NAME}=expired-token")
            )

        self.assertEqual(error.exception.status_code, 401)
        self.assertNotIn("expired-token", app_module.sessions)

    def test_login_creates_an_http_only_teacher_session(self):
        configured_hash = password_hash("correct-password")
        with patch.dict(
            "os.environ",
            {"TEACHER_CREDENTIALS": json.dumps({"teacher": configured_hash})},
        ):
            response = Response()
            result = app_module.login(
                app_module.LoginRequest(
                    username="teacher",
                    password="correct-password",
                ),
                response,
            )

        self.assertEqual(result, {"username": "teacher"})
        self.assertIn("httponly", response.headers["set-cookie"].lower())
        self.assertEqual(len(app_module.sessions), 1)

    def test_login_fails_closed_when_credentials_are_unconfigured(self):
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(HTTPException) as error:
                app_module.load_teacher_credentials()

        self.assertEqual(error.exception.status_code, 503)
