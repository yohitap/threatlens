from datetime import datetime, timezone
from ipaddress import ip_address

def normalize_event(item, line):
    if not isinstance(item, dict): raise ValueError(f"Record {line}: expected object")
    required = ("timestamp", "username", "ip", "action")
    missing = [k for k in required if not isinstance(item.get(k), str) or not item[k].strip()]
    if missing: raise ValueError(f"Record {line}: missing/invalid {', '.join(missing)}")
    try:
        ts = datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
        if ts.tzinfo is None: raise ValueError("timezone required")
        ip_address(item["ip"])
    except ValueError as e: raise ValueError(f"Record {line}: invalid timestamp or IP ({e})") from e
    if item["action"] not in {"login_failed", "login_success", "file_access"}:
        raise ValueError(f"Record {line}: unsupported action")
    return {"timestamp": ts.astimezone(timezone.utc).isoformat(), "username":item["username"], "ip":item["ip"], "action":item["action"]}
