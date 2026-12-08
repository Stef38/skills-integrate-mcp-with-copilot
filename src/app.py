"""
High School Management System API

A super simple FastAPI application that allows students to view and sign up
for extracurricular activities at Mergington High School.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

app = FastAPI(title="Mergington High School API",
              description="API for viewing and signing up for extracurricular activities")

logger = logging.getLogger(__name__)
SESSION_COOKIE_NAME = "teacher_session"
SESSION_DURATION_SECONDS = 8 * 60 * 60
PASSWORD_HASH_ITERATIONS = 600_000
sessions: dict[str, tuple[str, float]] = {}


class LoginRequest(BaseModel):
    username: str
    password: str


def is_valid_password_hash(password_hash: str) -> bool:
    try:
        algorithm, iterations, salt, digest = password_hash.split("$")
        iteration_count = int(iterations)
        salt_bytes = bytes.fromhex(salt)
        digest_bytes = bytes.fromhex(digest)
    except ValueError:
        return False

    return (
        algorithm == "pbkdf2_sha256"
        and PASSWORD_HASH_ITERATIONS <= iteration_count <= 5_000_000
        and len(salt_bytes) >= 16
        and len(digest_bytes) == hashlib.sha256().digest_size
    )


def load_teacher_credentials() -> dict[str, str]:
    configured_credentials = os.getenv("TEACHER_CREDENTIALS")
    if not configured_credentials:
        raise HTTPException(
            status_code=503,
            detail="Teacher login is not configured on this server",
        )

    try:
        credentials = json.loads(configured_credentials)
    except json.JSONDecodeError as error:
        logger.error("TEACHER_CREDENTIALS must be a JSON object")
        raise HTTPException(
            status_code=503,
            detail="Teacher login is misconfigured on this server",
        ) from error

    if (
        not isinstance(credentials, dict)
        or not credentials
        or any(
            not isinstance(username, str)
            or not username
            or not isinstance(password_hash, str)
            or not is_valid_password_hash(password_hash)
            for username, password_hash in credentials.items()
        )
    ):
        logger.error("TEACHER_CREDENTIALS contains invalid entries")
        raise HTTPException(
            status_code=503,
            detail="Teacher login is misconfigured on this server",
        )

    return credentials


def verify_password(password: str, password_hash: str) -> bool:
    algorithm, iterations, salt, digest = password_hash.split("$")
    actual_digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        int(iterations),
    )
    return algorithm == "pbkdf2_sha256" and hmac.compare_digest(
        actual_digest.hex(), digest
    )


def authenticated_teacher(request: Request) -> str | None:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None

    session = sessions.get(token)
    if session is None:
        return None

    username, expires_at = session
    if expires_at <= time.time():
        sessions.pop(token, None)
        return None

    return username


def require_teacher(request: Request) -> str:
    username = authenticated_teacher(request)
    if username is None:
        raise HTTPException(status_code=401, detail="Teacher login required")
    return username


def secure_cookie_enabled() -> bool:
    return os.getenv("COOKIE_SECURE", "true").lower() not in {"false", "0"}


# Mount the static files directory
current_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.get("/activities")
def get_activities():
    return activities


@app.post("/auth/login")
def login(
    credentials: LoginRequest,
    response: Response,
):
    teacher_credentials = load_teacher_credentials()
    password_hash = teacher_credentials.get(credentials.username)
    if password_hash is None or not verify_password(credentials.password, password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = secrets.token_urlsafe(32)
    sessions[token] = (
        credentials.username,
        time.time() + SESSION_DURATION_SECONDS,
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_DURATION_SECONDS,
        httponly=True,
        secure=secure_cookie_enabled(),
        samesite="strict",
        path="/",
    )
    return {"username": credentials.username}


@app.get("/auth/session")
def get_session(request: Request):
    username = authenticated_teacher(request)
    return {"authenticated": username is not None, "username": username}


@app.post("/auth/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if token:
        sessions.pop(token, None)
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=secure_cookie_enabled(),
        samesite="strict",
        path="/",
    )
    return {"message": "Logged out"}


@app.post(
    "/activities/{activity_name}/signup",
    dependencies=[Depends(require_teacher)],
)
def signup_for_activity(
    activity_name: str,
    email: str,
):
    """Sign up a student for an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete(
    "/activities/{activity_name}/unregister",
    dependencies=[Depends(require_teacher)],
)
def unregister_from_activity(
    activity_name: str,
    email: str,
):
    """Unregister a student from an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
