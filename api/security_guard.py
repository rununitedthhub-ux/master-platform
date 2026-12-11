import os
import hmac
import hashlib
import time
import secrets
import jwt
from fastapi import Request, HTTPException
from api.database import get_db

JWT_SECRET = os.environ.get("MASTER_JWT_SECRET", "nexus-master-default-secret-key-change-me").strip()
ADMIN_SECRET_CODE = os.environ.get("MASTER_ADMIN_CODE", "ADMIN999").strip()

_USED_NONCES = {}

def hash_password(password: str, salt: str = "") -> str:
    if not salt:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
    return f"{salt}${digest}"

def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
        check = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
        return hmac.compare_digest(check, digest)
    except Exception:
        return False

def create_session_token(user_id: str, username: str, role: str) -> str:
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + 86400 * 7
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

def decode_session_token(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except Exception:
        raise HTTPException(status_code=401, detail="INVALID_OR_EXPIRED_TOKEN")

def verify_request_integrity(request: Request, raw_body: bytes) -> None:
    ts_str = request.headers.get("X-Timestamp", "")
    nonce = request.headers.get("X-Nonce", "")
    sig = request.headers.get("X-Signature", "")
    if not ts_str or not nonce or not sig:
        raise HTTPException(status_code=403, detail="MISSING_SECURITY_HEADERS")
    try:
        ts = int(ts_str)
    except ValueError:
        raise HTTPException(status_code=403, detail="INVALID_TIMESTAMP")
    now = int(time.time())
    if abs(now - ts) > 60:
        raise HTTPException(status_code=403, detail="REQUEST_EXPIRED")
    expired_keys = [k for k, v in _USED_NONCES.items() if now - v > 120]
    for k in expired_keys:
        del _USED_NONCES[k]
    if nonce in _USED_NONCES:
        raise HTTPException(status_code=403, detail="REPLAY_ATTACK_DETECTED")
    _USED_NONCES[nonce] = now
    msg = f"{ts_str}.{nonce}.".encode("utf-8") + raw_body
    expected_sig = hashlib.sha256(msg).hexdigest()
    if not hmac.compare_digest(expected_sig, sig):
        raise HTTPException(status_code=403, detail="SIGNATURE_MISMATCH")

async def require_user(request: Request) -> dict:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="UNAUTHORIZED")
    token = auth.split(" ", 1)[1].strip()
    claims = decode_session_token(token)
    db = await get_db()
    user = db["users"].get(claims["username"])
    if not user or user.get("banned"):
        raise HTTPException(status_code=403, detail="ACCOUNT_SUSPENDED")
    return user

async def require_admin(request: Request) -> dict:
    user = await require_user(request)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="ADMIN_PRIVILEGE_REQUIRED")
    return user
