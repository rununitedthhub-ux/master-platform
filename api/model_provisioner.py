import base64
import json
import secrets
import time
import httpx
from api.database import get_db, save_db

_GH_CLIENT = httpx.AsyncClient(timeout=20.0)

async def provision_store_from_model(username: str, model_id: str, store_slug: str, store_title: str) -> dict:
    db = await get_db()
    user = db["users"].get(username)
    if not user:
        return {"ok": False, "error": "USER_NOT_FOUND"}

    model = next((m for m in db["models"] if m["id"] == model_id and m.get("active", True)), None)
    if not model:
        return {"ok": False, "error": "MODEL_NOT_AVAILABLE"}

    price = float(model["price"])
    if float(user.get("balance", 0.0)) < price:
        return {"ok": False, "error": "INSUFFICIENT_BALANCE"}

    clean_slug = "".join(c for c in store_slug.lower() if c.isalnum() or c == "-").strip("-")
    if len(clean_slug) < 3:
        return {"ok": False, "error": "INVALID_STORE_SLUG"}
    if any(s["slug"] == clean_slug for s in db["stores"]):
        return {"ok": False, "error": "SLUG_ALREADY_EXISTS"}

    gh_token = db["settings"].get("github_token", "").strip()
    gh_owner = db["settings"].get("github_owner", "").strip()
    source_repo = model.get("github_repo", "").strip()

    store_id = f"ST-{secrets.token_hex(4).upper()}"
    store_secret = f"sk_live_{secrets.token_hex(24)}"
    repo_name = f"store-{clean_slug}"
    live_url = f"https://{gh_owner}.github.io/{repo_name}/" if gh_owner else f"https://{clean_slug}.pending.local"
    repo_full = f"{gh_owner}/{repo_name}" if gh_owner else repo_name

    if gh_token and gh_owner and "/" in source_repo:
        headers = {
            "Authorization": f"Bearer {gh_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"
        }
        create_res = await _GH_CLIENT.post(
            "https://api.github.com/user/repos",
            headers=headers,
            json={
                "name": repo_name,
                "description": f"Tenant Store: {store_title} ({store_id})",
                "private": False,
                "auto_init": True
            }
        )
        if create_res.status_code not in (201, 422):
            return {"ok": False, "error": f"GITHUB_REPO_CREATE_FAILED_{create_res.status_code}"}

        tree_res = await _GH_CLIENT.get(
            f"https://api.github.com/repos/{source_repo}/git/trees/main?recursive=1",
            headers=headers
        )
        if tree_res.status_code != 200:
            tree_res = await _GH_CLIENT.get(
                f"https://api.github.com/repos/{source_repo}/git/trees/master?recursive=1",
                headers=headers
            )

        if tree_res.status_code == 200:
            files = [item for item in tree_res.json().get("tree", []) if item.get("type") == "blob"]
            for f_item in files[:40]:
                f_path = f_item["path"]
                blob_res = await _GH_CLIENT.get(f_item["url"], headers=headers)
                if blob_res.status_code == 200:
                    b64_content = blob_res.json().get("content", "").replace("\n", "")
                    await _GH_CLIENT.put(
                        f"https://api.github.com/repos/{gh_owner}/{repo_name}/contents/{f_path}",
                        headers=headers,
                        json={
                            "message": f"Provision {f_path} from {source_repo}",
                            "content": b64_content
                        }
                    )

        identity_payload = {
            "store_id": store_id,
            "store_secret": store_secret,
            "store_title": store_title,
            "owner": username,
            "model_id": model_id,
            "created_at": int(time.time())
        }
        id_b64 = base64.b64encode(json.dumps(identity_payload, indent=2).encode("utf-8")).decode("utf-8")
        await _GH_CLIENT.put(
            f"https://api.github.com/repos/{gh_owner}/{repo_name}/contents/store-identity.json",
            headers=headers,
            json={
                "message": "Inject tenant identity credentials",
                "content": id_b64
            }
        )
        await _GH_CLIENT.post(
            f"https://api.github.com/repos/{gh_owner}/{repo_name}/pages",
            headers=headers,
            json={"source": {"branch": "main", "path": "/"}}
        )

    user["balance"] = round(float(user["balance"]) - price, 2)
    now = int(time.time())
    duration_days = int(model.get("duration_days", 30))
    store_record = {
        "store_id": store_id,
        "store_secret": store_secret,
        "slug": clean_slug,
        "title": store_title,
        "owner": username,
        "model_id": model_id,
        "model_name": model["name"],
        "repo": repo_full,
        "url": live_url,
        "status": "active",
        "created_at": now,
        "expires_at": now + (duration_days * 86400)
    }
    db["stores"].insert(0, store_record)
    db["audit_logs"].insert(0, {
        "time": now,
        "type": "PROVISION_STORE",
        "user": username,
        "detail": f"Created {store_id} ({clean_slug}) using {model['name']}"
    })
    await save_db(db)
    return {"ok": True, "store": store_record, "balance": user["balance"]}
