A small Flask + SQLite notes app with server-side session management, authentication,
and session-linked authorization. Only Python 3.9+ is needed (no Docker or database server).

**App URL once running: http://localhost:8000**

## Setup (one command)

Clone the repo and open a terminal in the project folder.

### Windows (Command Prompt or PowerShell)
```
.\setup.bat
```
(Works in both PowerShell and Command Prompt. You can also double-click `setup.bat` in File Explorer.)

### macOS / Linux
```
chmod +x setup.sh
./setup.sh
```

Each script creates a virtual environment, installs `requirements.txt`, creates and seeds
`app.db` (SQLite), and starts the server on http://localhost:8000. Press `Ctrl+C` to stop it.

**Manual setup (any OS):**
```
python -m venv venv          # use python3 on macOS/Linux
venv\Scripts\activate        # Windows   |   source venv/bin/activate  (macOS/Linux)
pip install -r requirements.txt
python web_app.py
```

**To reset all data**, stop the server, delete `app.db`, and start it again.

## Pre-seeded test credentials

| Username | Password  | Role  | Owns    |
|----------|-----------|-------|---------|
| user1    | password1 | user  | note #1 |
| user2    | password2 | user  | note #2 |
| admin    | admin1    | admin | note #3 |

## Roles / states

| State | What they can do |
|---|---|
| Anonymous visitor | View the home page (`/`) and log in. Every other page returns 401. |
| Standard user | View, create, update, and delete **only their own** notes (`/user_dashboard`, `/notes/<id>`). |
| Administrator | View all users and all notes, and delete any note (`/admin_dashboard`, `/admin/notes/<id>/delete`). |

## Endpoints

| Method | Path | Access |
|---|---|---|
| GET  | `/` | anyone |
| POST | `/login` | anyone |
| POST | `/logout` | logged in |
| GET  | `/user_dashboard` | logged in (own notes only) |
| POST | `/notes` | logged in (create own note) |
| GET  | `/notes/<id>` | owner only, otherwise 403 |
| POST | `/notes/<id>/update` | owner only, otherwise 403 |
| POST | `/notes/<id>/delete` | owner only, otherwise 403 |
| GET  | `/admin_dashboard` | admin only (401 if anonymous, 403 for non-admins) |
| POST | `/admin/notes/<id>/delete` | admin only (401 if anonymous, 403 for non-admins) |

## Session design

- Session IDs come from `secrets.token_urlsafe(32)` (256 bits, CSPRNG) and are stored in the `sessions` table in `app.db`.
- A new ID is issued at every login, and any ID the client already had is deleted (session fixation defense).
- Logout deletes the server-side session row.
- User identity and role are read only from the server-side session record.
- Non-owners get 403 on another user's notes; admin routes give 401 with no session and 403 for non-admins.

The security requirements document (PDF) is in this repository.
