"""
Task 4 Lab — Synthetic Authentication Server
Runs on localhost:8000 only. No real credentials. Lab use only.
"""
import hashlib
import bcrypt
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from storage import log_attempt, get_stats

app = FastAPI(title="Task4 Password Lab — Synthetic Auth Server")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Synthetic accounts (no real users) ──────────────────────────────────────
# MD5 (weak, no salt)
def _md5(pw: str) -> str:
    return hashlib.md5(pw.encode()).hexdigest()

# SHA-512crypt (Linux shadow format simulation)
def _sha512(pw: str, salt: str = "labsalt123") -> str:
    return hashlib.sha512((salt + pw).encode()).hexdigest()

# bcrypt (strong, cost 12)
_BCRYPT_HASHES = {
    "labuser":   bcrypt.hashpw(b"123456",   bcrypt.gensalt(rounds=12)),
    "testuser":  bcrypt.hashpw(b"password", bcrypt.gensalt(rounds=12)),
    "adminuser": bcrypt.hashpw(b"iloveyou", bcrypt.gensalt(rounds=12)),
}

ACCOUNTS = {
    # hash_type -> {username -> hashed_password}
    "md5": {
        "labuser":   _md5("123456"),
        "testuser":  _md5("password"),
        "adminuser": _md5("iloveyou"),
    },
    "sha512": {
        "labuser":   _sha512("123456"),
        "testuser":  _sha512("password"),
        "adminuser": _sha512("iloveyou"),
    },
    "bcrypt": _BCRYPT_HASHES,
}


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=1, max_length=64)
    hash_type: str = Field(default="bcrypt")  # "md5" | "sha512" | "bcrypt"


@app.get("/health")
def health():
    return {"status": "ok", "environment": "synthetic-local-lab", "note": "Task 4 Password Cracking Lab"}


@app.get("/accounts")
def list_accounts():
    return {"accounts": list(ACCOUNTS["md5"].keys()), "note": "Synthetic lab accounts only"}


@app.post("/login")
def login(payload: LoginRequest):
    hash_type = payload.hash_type.lower()
    if hash_type not in ACCOUNTS:
        return {"authenticated": False, "error": "unknown hash_type"}

    stored = ACCOUNTS[hash_type].get(payload.username)
    if stored is None:
        log_attempt(payload.username, payload.password, hash_type, False)
        return {"authenticated": False}

    if hash_type == "bcrypt":
        ok = bcrypt.checkpw(payload.password.encode(), stored)
    elif hash_type == "md5":
        ok = stored == _md5(payload.password)
    else:  # sha512
        ok = stored == _sha512(payload.password)

    log_attempt(payload.username, payload.password, hash_type, ok)
    return {"authenticated": bool(ok)}


@app.get("/stats")
def stats():
    return get_stats()
