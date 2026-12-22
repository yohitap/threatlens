import csv, hashlib, io, json, uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from .db import connect, init_db
from .schemas import normalize_event
from .detection import detect

def now(): return datetime.now(timezone.utc).isoformat()
def uid(prefix): return prefix + uuid.uuid4().hex[:12]
@asynccontextmanager
async def lifespan(app):
    init_db()
    yield
app=FastAPI(title="ThreatLens API", version="0.1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173","http://127.0.0.1:5173"], allow_methods=["GET","POST"], allow_headers=["*"])
@app.get("/api/health")
def health(): return {"status":"ok", "mode":"local-no-ai"}
@app.post("/api/uploads")
async def upload(file:UploadFile=File(...)):
    data=await file.read(2_000_001)
    if len(data)>2_000_000: raise HTTPException(413,"File exceeds 2 MB MVP limit")
    name=file.filename or "unknown"
    if not name.lower().endswith((".json",".csv")): raise HTTPException(415,"Only .json or .csv accepted")
    try:
        decoded=data.decode("utf-8-sig")
        if name.lower().endswith(".json"):
            rows=json.loads(decoded)
            if not isinstance(rows,list): raise ValueError("JSON root must be an array")
        else: rows=list(csv.DictReader(io.StringIO(decoded)))
        if not rows or len(rows)>5000: raise ValueError("Provide 1–5000 events")
        events=[normalize_event(r,i+1) for i,r in enumerate(rows)]
    except (UnicodeError,ValueError,csv.Error,json.JSONDecodeError) as exc: raise HTTPException(422,str(exc)) from exc
    upload_id=uid("U")
    for event in events: event["id"]=uid("EV")
    findings=detect(events)
    with connect() as db:
        db.execute("INSERT INTO uploads VALUES(?,?,?,?,?)",(upload_id,name,hashlib.sha256(data).hexdigest(),len(events),now()))
        db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?)",[(e["id"],upload_id,e["timestamp"],e["username"],e["ip"],e["action"],json.dumps(e,sort_keys=True)) for e in events])
        for f in findings:
            incident_id=uid("INC")
            db.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?)",(incident_id,upload_id,f["title"],f["severity"],f["outcome"],f["confidence"],f["hypothesis"],f["rule_id"]))
            for event_id in f["event_ids"]:
                db.execute("INSERT INTO evidence VALUES(?,?,?,?)",(uid("E"),incident_id,event_id,f["note"]))
            for action,detail in [("rule_match",f["rule_id"]),("evidence_link",f"Linked {len(f['event_ids'])} original events"),("claim_audit","Hypothesis marked unproven; attribution unknown")]:
                db.execute("INSERT INTO steps(incident_id,action,detail,created_at) VALUES(?,?,?,?)",(incident_id,action,detail,now()))
    return {"upload_id":upload_id,"sha256":hashlib.sha256(data).hexdigest(),"events":len(events),"incidents":len(findings)}
@app.get("/api/dashboard")
def dashboard():
    with connect() as db:
        events=db.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
        incidents=db.execute("SELECT COUNT(*) n FROM incidents").fetchone()["n"]
        uploads=db.execute("SELECT COUNT(*) n FROM uploads").fetchone()["n"]
    return {"events":events,"incidents":incidents,"uploads":uploads,"mode":"local-no-ai"}
@app.get("/api/events")
def events(limit:int=100):
    if not 1<=limit<=500: raise HTTPException(422,"limit must be 1–500")
    with connect() as db: rows=db.execute("SELECT * FROM events ORDER BY ts DESC LIMIT ?",(limit,)).fetchall()
    return [dict(r) for r in rows]
@app.get("/api/incidents")
def incidents():
    with connect() as db: rows=db.execute("SELECT * FROM incidents ORDER BY rowid DESC").fetchall()
    return [dict(r) for r in rows]
@app.get("/api/incidents/{incident_id}")
def incident(incident_id:str):
    with connect() as db:
        row=db.execute("SELECT * FROM incidents WHERE id=?",(incident_id,)).fetchone()
        if row is None: raise HTTPException(404,"Incident not found")
        evidence=db.execute("SELECT evidence.id, evidence.note, events.id event_id, events.ts, events.username, events.ip, events.action FROM evidence JOIN events ON events.id=evidence.event_id WHERE evidence.incident_id=? ORDER BY events.ts",(incident_id,)).fetchall()
        steps=db.execute("SELECT action,detail,created_at FROM steps WHERE incident_id=? ORDER BY id",(incident_id,)).fetchall()
        upload=db.execute("SELECT sha256,name FROM uploads WHERE id=?",(row["upload_id"],)).fetchone()
    return {**dict(row),"evidence":[dict(e) for e in evidence],"steps":[dict(s) for s in steps],"source":dict(upload),"audit":{"supported_event_count":len(evidence),"hypothesis_verified":False,"unknowns":["Was activity authorized?","Is this source an approved test or VPN?"],"contradictions_checked":False}}
@app.get("/api/incidents/{incident_id}/export")
def export(incident_id:str): return incident(incident_id)
