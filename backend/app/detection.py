from collections import defaultdict
from datetime import datetime, timedelta

RULE_ID = "AUTH-FAIL-001"
def detect(events, threshold=5, minutes=10):
    # Group by both account and source IP to avoid misleading correlations.
    groups = defaultdict(list)
    for event in events:
        if event["action"] == "login_failed": groups[(event["username"],event["ip"])].append(event)
    findings=[]
    for (username,ip), group in groups.items():
        group.sort(key=lambda e:e["timestamp"])
        for i,start in enumerate(group):
            end = datetime.fromisoformat(start["timestamp"]) + timedelta(minutes=minutes)
            window = [e for e in group[i:] if datetime.fromisoformat(e["timestamp"]) <= end]
            if len(window)>=threshold:
                findings.append({"title":f"Repeated login failures: {username}", "severity":"medium", "outcome":"inconclusive", "confidence":"high in pattern; low in attribution", "hypothesis":f"Possible password guessing from {ip}; authorization unknown.", "rule_id":RULE_ID, "event_ids":[e["id"] for e in window], "note":f"{len(window)} failed logins for {username} from {ip} within {minutes} minutes"})
                break
    return findings
