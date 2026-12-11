import time
import httpx
from api.database import get_db, save_db

_PAY_CLIENT = httpx.AsyncClient(timeout=12.0)

async def redeem_truewallet_voucher(username: str, voucher_link: str) -> dict:
    db = await get_db()
    settings = db["settings"]
    if not settings.get("tw_enabled", True):
        return {"ok": False, "error": "CHANNEL_DISABLED"}
    api_url = settings.get("tw_api_url", "").strip()
    api_key = settings.get("tw_api_key", "").strip()
    if not api_url or not api_key:
        return {"ok": False, "error": "PAYMENT_GATEWAY_NOT_CONFIGURED"}

    clean_hash = voucher_link.strip().split("?v=")[-1].split("/")[-1].strip()
    if not clean_hash or len(clean_hash) < 10:
        return {"ok": False, "error": "INVALID_VOUCHER_FORMAT"}
    if clean_hash in db["used_vouchers"]:
        return {"ok": False, "error": "VOUCHER_ALREADY_REDEEMED"}

    try:
        headers = {
            "Authorization": f"Bearer {api_key}",
            "X-Api-Key": api_key,
            "Content-Type": "application/json"
        }
        r = await _PAY_CLIENT.post(
            api_url,
            headers=headers,
            json={"voucher": voucher_link.strip(), "hash": clean_hash, "api_key": api_key}
        )
        res = r.json()
        amount = 0.0
        if res.get("status") in ("success", "ok", 200) or res.get("success") is True:
            amount = float(res.get("amount") or res.get("data", {}).get("amount") or 0)
        if amount <= 0:
            return {"ok": False, "error": res.get("message") or res.get("error") or "VOUCHER_REJECTED"}

        db["used_vouchers"].append(clean_hash)
        user = db["users"][username]
        user["balance"] = round(float(user.get("balance", 0.0)) + amount, 2)
        db["audit_logs"].insert(0, {
            "time": int(time.time()),
            "type": "TOPUP_TW",
            "user": username,
            "detail": f"+{amount:.2f} THB ({clean_hash[:8]}...)"
        })
        await save_db(db)
        return {"ok": True, "amount": amount, "balance": user["balance"]}
    except Exception as e:
        return {"ok": False, "error": f"GATEWAY_CONNECTION_FAILED: {str(e)}"}
