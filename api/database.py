import os
import json
import httpx

UPSTASH_URL = os.environ.get("UPSTASH_REDIS_REST_URL", "").strip().strip('"').strip("'")
UPSTASH_TOKEN = os.environ.get("UPSTASH_REDIS_REST_TOKEN", "").strip().strip('"').strip("'")

_MEMORY_DB = None
_CLIENT = httpx.AsyncClient(timeout=8.0)

def _default_state() -> dict:
    return {
        "users": {},
        "models": [],
        "stores": [],
        "used_vouchers": [],
        "settings": {
            "site_name": "NEXUS CLOUD ENGINE",
            "github_token": "",
            "github_owner": "",
            "tw_api_url": "",
            "tw_api_key": "",
            "tw_enabled": True,
            "bank_name": "",
            "bank_account": "",
            "bank_holder": "",
            "bank_enabled": True,
            "promptpay_id": "",
            "promptpay_enabled": True
        },
        "audit_logs": []
    }

async def get_db() -> dict:
    global _MEMORY_DB
    base = _default_state()
    if not UPSTASH_URL.startswith("http") or not UPSTASH_TOKEN:
        if _MEMORY_DB is None:
            _MEMORY_DB = base
        return _MEMORY_DB
    try:
        r = await _CLIENT.get(
            f"{UPSTASH_URL}/get/nexus_master_v1",
            headers={"Authorization": f"Bearer {UPSTASH_TOKEN}"}
        )
        raw = r.json().get("result")
        if not raw:
            await save_db(base)
            return base
        data = json.loads(raw)
        for k, v in base.items():
            if k not in data:
                data[k] = v
        for k, v in base["settings"].items():
            if k not in data["settings"]:
                data["settings"][k] = v
        _MEMORY_DB = data
        return data
    except Exception:
        if _MEMORY_DB is None:
            _MEMORY_DB = base
        return _MEMORY_DB

async def save_db(data: dict) -> None:
    global _MEMORY_DB
    _MEMORY_DB = data
    if not UPSTASH_URL.startswith("http") or not UPSTASH_TOKEN:
        return
    try:
        await _CLIENT.post(
            f"{UPSTASH_URL}/set/nexus_master_v1",
            headers={"Authorization": f"Bearer {UPSTASH_TOKEN}"},
            content=json.dumps(data, ensure_ascii=False)
        )
    except Exception:
        pass
