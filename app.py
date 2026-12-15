import argparse
import hmac
import os
import secrets
import shutil
import sqlite3
import uuid
from contextlib import asynccontextmanager, contextmanager
from getpass import getpass
from pathlib import Path
from typing import Annotated
from urllib.parse import parse_qs

from anyio import CapacityLimiter, to_thread
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pwdlib import PasswordHash
from python_multipart.exceptions import MultipartParseError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.middleware.sessions import SessionMiddleware

BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("DATA_DIR", BASE / "data"))
UPLOADS = DATA / "uploads"
DB_PATH = DATA / "dropoff.db"
SECRET_KEY = os.environ.get("SECRET_KEY", "")
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_UPLOAD_BODY = MAX_FILE_BYTES + 64 * 1024
MAX_FORM_BYTES = 8 * 1024

passwords = PasswordHash.recommended()
password_check_limit = CapacityLimiter(2)
dummy_hash = passwords.hash(secrets.token_urlsafe(32))


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db():
    UPLOADS.mkdir(mode=0o700, parents=True, exist_ok=True)
    with db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE,
                display_name TEXT,
                password_hash TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY,
                user_id INTEGER,
                stored_name TEXT,
                original_name TEXT,
                uploaded_at TEXT DEFAULT (datetime('now'))
            )
            """
        )


@asynccontextmanager
async def lifespan(app):
    if len(SECRET_KEY) < 32:
        raise RuntimeError("Set SECRET_KEY to a randomly generated value of at least 32 characters.")
    init_db()
    yield


app = FastAPI(lifespan=lifespan)
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    max_age=8 * 60 * 60,
    same_site="lax",
    https_only=os.environ.get("COOKIE_SECURE", "1") != "0",
)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


def session_tag(user):
    # Tying the signed session to the current password hash revokes it on reset.
    return hmac.digest(
        SECRET_KEY.encode(), user["password_hash"].encode(), "sha256"
    ).hex()


def current_user(request: Request):
    user_id = request.session.get("user_id")
    if user_id is None:
        return None
    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user and hmac.compare_digest(request.session.get("session_tag", ""), session_tag(user)):
        return user
    request.session.clear()
    return None


def page(request: Request, name: str, **context):
    token = request.session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return templates.TemplateResponse(
        request, name, {"csrf_token": token, **context},
        headers={"Cache-Control": "no-store"},
    )


def check_csrf(request: Request, token):
    expected = request.session.get("csrf_token")
    if not (
        expected and isinstance(token, str) and token.isascii()
        and hmac.compare_digest(expected, token)
    ):
        raise HTTPException(403, "Invalid form token. Reload the page and try again.")


class BodyTooLarge(MultiPartException):
    pass


async def limited_body(request: Request, limit: int):
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise BodyTooLarge("Request body is too large.")
        yield chunk


async def text_form(request: Request):
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise HTTPException(415, "Expected a URL-encoded form.")
    try:
        body = b"".join([chunk async for chunk in limited_body(request, MAX_FORM_BYTES)])
        fields = parse_qs(
            body.decode("utf-8"), errors="strict", keep_blank_values=True, max_num_fields=4
        )
    except BodyTooLarge as exc:
        raise HTTPException(413, exc.message) from exc
    except ValueError as exc:
        raise HTTPException(400, "Invalid form data.") from exc
    return {name: values[0] for name, values in fields.items()}


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    user = current_user(request)
    files = []
    if user:
        with db() as conn:
            files = conn.execute(
                "SELECT * FROM files WHERE user_id = ? ORDER BY id DESC", (user["id"],)
            ).fetchall()
    return page(request, "home.html", user=user, files=files)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: bool = False):
    return page(request, "login.html", error=error)


def authenticate(username: str, password: str):
    with db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username.strip().lower(),)
        ).fetchone()
    stored_hash = user["password_hash"] if user else ""
    if not isinstance(stored_hash, str) or not stored_hash.startswith("$argon2id$"):
        passwords.verify(password, dummy_hash)
        return None
    if passwords.verify(password, stored_hash):
        return user
    return None


@app.post("/login")
async def login(request: Request):
    fields = await text_form(request)
    check_csrf(request, fields.get("csrf_token"))
    user = await to_thread.run_sync(
        authenticate, fields.get("username", ""), fields.get("password", ""),
        limiter=password_check_limit,
    )
    if not user:
        return RedirectResponse("/login?error=1", status_code=303)
    request.session.clear()
    request.session.update(user_id=user["id"], session_tag=session_tag(user))
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
async def logout(request: Request):
    fields = await text_form(request)
    check_csrf(request, fields.get("csrf_token"))
    request.session.clear()
    return RedirectResponse("/", status_code=303)


def download_name(filename: str):
    basename = filename.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(char for char in basename if char.isprintable()).strip()[:255]
    return name if name and name not in (".", "..") else "upload.bin"


def save_upload(user_id: int, file: UploadFile):
    original = download_name(file.filename or "")
    stored = uuid.uuid4().hex
    dest = UPLOADS / stored
    output = dest.open("xb")
    try:
        with output:
            shutil.copyfileobj(file.file, output)
        with db() as conn:
            conn.execute(
                "INSERT INTO files (user_id, stored_name, original_name) VALUES (?, ?, ?)",
                (user_id, stored, original),
            )
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


@app.post("/upload")
async def upload(request: Request):
    user = await run_in_threadpool(current_user, request)
    if not user:
        return RedirectResponse("/login", status_code=303)

    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "multipart/form-data":
        raise HTTPException(415, "Expected a multipart form.")
    parser = MultiPartParser(
        request.headers, limited_body(request, MAX_UPLOAD_BODY),
        max_files=1, max_fields=1, max_part_size=1024,
    )
    try:
        fields = await parser.parse()
    except BodyTooLarge as exc:
        raise HTTPException(413, exc.message) from exc
    except (MultiPartException, MultipartParseError) as exc:
        raise HTTPException(400, "Invalid upload form.") from exc

    try:
        check_csrf(request, fields.get("csrf_token"))
        file = fields.get("file")
        if not isinstance(file, UploadFile):
            raise HTTPException(400, "Select a file to upload.")
        if file.size > MAX_FILE_BYTES:
            raise HTTPException(413, "The file exceeds the 16 MiB upload limit.")
        await run_in_threadpool(save_upload, user["id"], file)
    finally:
        await fields.close()
    return RedirectResponse("/", status_code=303)


@app.get("/download")
def download(request: Request, id: Annotated[int, Query(ge=1, le=2**63 - 1)]):
    user = current_user(request)
    if not user:
        return HTMLResponse("Sign in to download your files.", status_code=401)

    with db() as conn:
        row = conn.execute(
            "SELECT stored_name, original_name FROM files WHERE user_id = ? AND id = ?",
            (user["id"], id),
        ).fetchone()
    if not row:
        raise HTTPException(404, "That file is not in your drop.")

    # Existing uploads still use their original stored names.
    stored = row["stored_name"]
    root = UPLOADS.resolve()
    if not stored or any(char in stored for char in "/\\:\0") or stored in (".", ".."):
        raise HTTPException(404, "That file is not in your drop.")
    path = root / stored
    if path.resolve() != path or not path.is_file():
        raise HTTPException(404, "That file is not in your drop.")

    return FileResponse(
        path, filename=download_name(row["original_name"] or ""),
        media_type="application/octet-stream",
        headers={"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"},
    )


@app.get("/health")
def health():
    return {"ok": True}


def set_password():
    parser = argparse.ArgumentParser(description="Create a student account or reset its password.")
    parser.add_argument("username")
    parser.add_argument("display_name")
    args = parser.parse_args()
    username, display_name = args.username.strip().lower(), args.display_name.strip()
    if not username or not display_name:
        parser.error("Enter a username and display name.")
    password = getpass("New password: ")
    if not 12 <= len(password) <= 256 or password != getpass("Confirm password: "):
        parser.error("Use a matching password of 12 to 256 characters.")
    init_db()
    hashed = passwords.hash(password)
    with db() as conn:
        conn.execute(
            """
            INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, ?)
            ON CONFLICT(username) DO UPDATE
            SET display_name = excluded.display_name, password_hash = excluded.password_hash
            """,
            (username, display_name, hashed),
        )


if __name__ == "__main__":
    set_password()
