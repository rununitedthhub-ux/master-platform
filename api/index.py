import time
import secrets
import httpx
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from api.database import get_db, save_db
from api.security_guard import (
    ADMIN_SECRET_CODE,
    hash_password,
    verify_password,
    create_session_token,
    verify_request_integrity,
    require_user,
    require_admin
)
from api.payment_verify import redeem_truewallet_voucher
from api.model_provisioner import provision_store_from_model

app = FastAPI()

@app.get("/api/health")
async def health():
    db = await get_db()
    return {
        "status": "online",
        "site_name": db["settings"].get("site_name", "NEXUS CLOUD ENGINE"),
        "models_count": len(db["models"]),
        "stores_count": len(db["stores"])
    }

@app.post("/api/auth/register")
async def register(request: Request):
    raw = await request.body()
    verify_request_integrity(request, raw)
    body = await request.json()
    username = str(body.get("username", "")).strip().lower()
    password = str(body.get("password", "")).strip()
    admin_code = str(body.get("admin_code", "")).strip()

    if len(username) < 4 or len(password) < 6 or not username.isalnum():
        raise HTTPException(status_code=400, detail="INVALID_CREDENTIALS_FORMAT")

    db = await get_db()
    if username in db["users"]:
        raise HTTPException(status_code=409, detail="USERNAME_EXISTS")

    is_first_user = len(db["users"]) == 0
    role = "admin" if (is_first_user or (admin_code and admin_code == ADMIN_SECRET_CODE)) else "user"
    user_id = f"USR-{secrets.token_hex(4).upper()}"

    db["users"][username] = {
        "id": user_id,
        "username": username,
        "password_hash": hash_password(password),
        "role": role,
        "balance": 0.0,
        "banned": False,
        "created_at": int(time.time())
    }
    db["audit_logs"].insert(0, {
        "time": int(time.time()),
        "type": "REGISTER",
        "user": username,
        "detail": f"Role={role}"
    })
    await save_db(db)
    token = create_session_token(user_id, username, role)
    return {"ok": True, "token": token, "user": {"id": user_id, "username": username, "role": role, "balance": 0.0}}

@app.post("/api/auth/login")
async def login(request: Request):
    raw = await request.body()
    verify_request_integrity(request, raw)
    body = await request.json()
    username = str(body.get("username", "")).strip().lower()
    password = str(body.get("password", "")).strip()

    db = await get_db()
    user = db["users"].get(username)
    if not user or not verify_password(password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="INVALID_USERNAME_OR_PASSWORD")
    if user.get("banned"):
        raise HTTPException(status_code=403, detail="ACCOUNT_SUSPENDED")

    token = create_session_token(user["id"], username, user["role"])
    return {
        "ok": True,
        "token": token,
        "user": {
            "id": user["id"],
            "username": username,
            "role": user["role"],
            "balance": user["balance"]
        }
    }

@app.get("/api/me")
async def get_me(request: Request):
    user = await require_user(request)
    db = await get_db()
    my_stores = [s for s in db["stores"] if s["owner"] == user["username"]]
    public_models = [m for m in db["models"] if m.get("active", True)]
    s = db["settings"]
    payment_methods = {
        "tw_enabled": s.get("tw_enabled", True) and bool(s.get("tw_api_url")),
        "bank_enabled": s.get("bank_enabled", True) and bool(s.get("bank_account")),
        "bank_name": s.get("bank_name", ""),
        "bank_account": s.get("bank_account", ""),
        "bank_holder": s.get("bank_holder", ""),
        "promptpay_enabled": s.get("promptpay_enabled", True) and bool(s.get("promptpay_id")),
        "promptpay_id": s.get("promptpay_id", "")
    }
    return {
        "ok": True,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "balance": user["balance"]
        },
        "models": public_models,
        "stores": my_stores,
        "payment_methods": payment_methods
    }

@app.post("/api/topup/truewallet")
async def topup_tw(request: Request):
    raw = await request.body()
    verify_request_integrity(request, raw)
    user = await require_user(request)
    body = await request.json()
    voucher = str(body.get("voucher", "")).strip()
    res = await redeem_truewallet_voucher(user["username"], voucher)
    if not res["ok"]:
        raise HTTPException(status_code=400, detail=res["error"])
    return res

@app.post("/api/stores/rent")
async def rent_store(request: Request):
    raw = await request.body()
    verify_request_integrity(request, raw)
    user = await require_user(request)
    body = await request.json()
    model_id = str(body.get("model_id", "")).strip()
    slug = str(body.get("slug", "")).strip()
    title = str(body.get("title", "")).strip() or slug
    res = await provision_store_from_model(user["username"], model_id, slug, title)
    if not res["ok"]:
        raise HTTPException(status_code=400, detail=res["error"])
    return res

@app.post("/api/v1/verify-store")
async def verify_child_store(request: Request):
    body = await request.json()
    store_id = str(body.get("store_id", "")).strip()
    store_secret = str(body.get("store_secret", "")).strip()
    db = await get_db()
    store = next((s for s in db["stores"] if s["store_id"] == store_id), None)
    if not store or store["store_secret"] != store_secret:
        return JSONResponse(status_code=403, content={"valid": False, "reason": "INVALID_CREDENTIALS"})
    now = int(time.time())
    if store["status"] != "active" or now > int(store["expires_at"]):
        return JSONResponse(status_code=403, content={"valid": False, "reason": "SUSPENDED_OR_EXPIRED"})
    return {
        "valid": True,
        "store_id": store["store_id"],
        "slug": store["slug"],
        "title": store["title"],
        "expires_at": store["expires_at"]
    }

@app.get("/api/admin/overview")
async def admin_overview(request: Request):
    await require_admin(request)
    db = await get_db()
    users_list = [
        {
            "id": u["id"],
            "username": u["username"],
            "role": u["role"],
            "balance": u["balance"],
            "banned": u.get("banned", False)
        }
        for u in db["users"].values()
    ]
    return {
        "ok": True,
        "settings": db["settings"],
        "models": db["models"],
        "stores": db["stores"],
        "users": users_list,
        "audit_logs": db["audit_logs"][:50]
    }

@app.post("/api/admin/settings")
async def admin_save_settings(request: Request):
    raw = await request.body()
    verify_request_integrity(request, raw)
    admin = await require_admin(request)
    body = await request.json()
    db = await get_db()
    allowed_keys = [
        "site_name", "github_token", "github_owner",
        "tw_api_url", "tw_api_key", "tw_enabled",
        "bank_name", "bank_account", "bank_holder", "bank_enabled",
        "promptpay_id", "promptpay_enabled"
    ]
    for k in allowed_keys:
        if k in body:
            db["settings"][k] = body[k]
    db["audit_logs"].insert(0, {
        "time": int(time.time()),
        "type": "UPDATE_SETTINGS",
        "user": admin["username"],
        "detail": "Updated master platform & payment settings"
    })
    await save_db(db)
    return {"ok": True}

@app.post("/api/admin/verify-tokens")
async def admin_verify_tokens(request: Request):
    raw = await request.body()
    verify_request_integrity(request, raw)
    await require_admin(request)
    db = await get_db()
    gh_token = db["settings"].get("github_token", "").strip()
    gh_status = {"connected": False, "login": None}
    if gh_token:
        try:
            async with httpx.AsyncClient(timeout=6.0) as c:
                r = await c.get("https://api.github.com/user", headers={"Authorization": f"Bearer {gh_token}"})
                if r.status_code == 200:
                    gh_status = {"connected": True, "login": r.json().get("login")}
        except Exception:
            pass
    return {
        "ok": True,
        "github": gh_status,
        "tw_configured": bool(db["settings"].get("tw_api_url") and db["settings"].get("tw_api_key"))
    }

@app.post("/api/admin/models")
async def admin_manage_models(request: Request):
    raw = await request.body()
    verify_request_integrity(request, raw)
    admin = await require_admin(request)
    body = await request.json()
    action = body.get("action")
    db = await get_db()

    if action == "create":
        model_id = f"MDL-{secrets.token_hex(3).upper()}"
        db["models"].append({
            "id": model_id,
            "name": str(body.get("name", "Untitled Model")).strip(),
            "github_repo": str(body.get("github_repo", "")).strip(),
            "price": float(body.get("price", 0)),
            "duration_days": int(body.get("duration_days", 30)),
            "description": str(body.get("description", "")).strip(),
            "active": True
        })
        db["audit_logs"].insert(0, {
            "time": int(time.time()),
            "type": "ADD_MODEL",
            "user": admin["username"],
            "detail": f"Added {model_id}"
        })
    elif action == "delete":
        target_id = body.get("id")
        db["models"] = [m for m in db["models"] if m["id"] != target_id]
    elif action == "toggle":
        target_id = body.get("id")
        for m in db["models"]:
            if m["id"] == target_id:
                m["active"] = not m.get("active", True)

    await save_db(db)
    return {"ok": True, "models": db["models"]}

@app.post("/api/admin/stores/control")
async def admin_control_store(request: Request):
    raw = await request.body()
    verify_request_integrity(request, raw)
    admin = await require_admin(request)
    body = await request.json()
    store_id = body.get("store_id")
    action = body.get("action")
    db = await get_db()
    for s in db["stores"]:
        if s["store_id"] == store_id:
            if action == "toggle_status":
                s["status"] = "suspended" if s["status"] == "active" else "active"
            elif action == "extend_30d":
                base_t = max(int(time.time()), int(s["expires_at"]))
                s["expires_at"] = base_t + (30 * 86400)
                s["status"] = "active"
            elif action == "delete":
                db["stores"] = [x for x in db["stores"] if x["store_id"] != store_id]
            db["audit_logs"].insert(0, {
                "time": int(time.time()),
                "type": "STORE_CONTROL",
                "user": admin["username"],
                "detail": f"{action} on {store_id}"
            })
            break
    await save_db(db)
    return {"ok": True}

@app.post("/api/admin/users/balance")
async def admin_adjust_balance(request: Request):
    raw = await request.body()
    verify_request_integrity(request, raw)
    admin = await require_admin(request)
    body = await request.json()
    target_user = str(body.get("username", "")).strip().lower()
    delta = float(body.get("amount", 0))
    db = await get_db()
    if target_user not in db["users"]:
        raise HTTPException(status_code=404, detail="USER_NOT_FOUND")
    db["users"][target_user]["balance"] = round(float(db["users"][target_user]["balance"]) + delta, 2)
    db["audit_logs"].insert(0, {
        "time": int(time.time()),
        "type": "ADJUST_BALANCE",
        "user": admin["username"],
        "detail": f"{target_user} {delta:+.2f} THB"
    })
    await save_db(db)
    return {"ok": True, "balance": db["users"][target_user]["balance"]}
