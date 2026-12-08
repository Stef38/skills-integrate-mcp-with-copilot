# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Teacher-only activity registration and unregistration
- Public viewing of activities and participant lists

## Getting Started

1. Install the dependencies:

   ```
   pip install fastapi uvicorn
   ```

2. Run the application:

   ```
   python app.py
   ```

3. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## Configure teacher access

Teacher passwords must not be committed to the repository. Configure
`TEACHER_CREDENTIALS` as a JSON object mapping usernames to PBKDF2-SHA256
password hashes. Generate a hash with:

```sh
python - <<'PY'
import getpass
import hashlib
import secrets

password = getpass.getpass("Teacher password: ")
salt = secrets.token_bytes(16)
iterations = 600_000
digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
print(f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}")
PY
```

Set `TEACHER_CREDENTIALS` through your deployment's secret manager, for example
as `{"teacher1":"<generated-hash>"}`. Multiple teacher accounts can be included
in the object. For local HTTP development only, set `COOKIE_SECURE=false`; the
default is to mark the session cookie secure, as required for HTTPS deployments.
Sessions are held in memory and expire after eight hours, so teachers need to
log in again after a server restart.

## API Endpoints

| Method | Endpoint                                                          | Description                                                         |
| ------ | ----------------------------------------------------------------- | ------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Get all activities with their details and current participant count |
| POST   | `/auth/login`                                                      | Start a teacher session                                             |
| GET    | `/auth/session`                                                    | Check the current session                                           |
| POST   | `/auth/logout`                                                     | End the current teacher session                                     |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Register a student (teacher session required)                       |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Unregister a student (teacher session required)                  |

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
