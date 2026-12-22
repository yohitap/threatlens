from app.detection import detect
from app.schemas import normalize_event

def test_detection_requires_same_account_and_ip():
    rows=[{"timestamp":f"2026-12-22T10:00:{i:02d}Z","username":"alex","ip":"192.0.2.1" if i<4 else "192.0.2.2","action":"login_failed"} for i in range(6)]
    events=[{**normalize_event(r,i),"id":str(i)} for i,r in enumerate(rows)]
    assert detect(events)==[]

def test_five_failures_detected():
    rows=[{"timestamp":f"2026-12-22T10:00:{i:02d}Z","username":"alex","ip":"192.0.2.1","action":"login_failed"} for i in range(5)]
    events=[{**normalize_event(r,i),"id":str(i)} for i,r in enumerate(rows)]
    result=detect(events)
    assert len(result)==1
    assert result[0]["outcome"]=="inconclusive"
