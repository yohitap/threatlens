from contextlib import asynccontextmanager
from uuid import UUID

from fastapi import (
    Depends,
    FastAPI,
    File,
    HTTPException,
    Query,
    UploadFile,
)
from fastapi.middleware.cors import CORSMiddleware
from app.routers.investigations import router as investigations_router
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import (
    check_database_connection,
    close_database,
    get_db,
    init_db,
)
from app.models import Incident, LogSource, SecurityEvent
from app.services.detection_service import DetectionService
from app.services.evidence_service import (
    EvidenceError,
    EvidenceService,
)
from app.services.log_ingestion_service import (
    LogIngestionError,
    LogIngestionService,
)


settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield
    close_database()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="ThreatLens Security Investigation API",
    lifespan=lifespan,
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


def valid_uuid(value: str) -> str:
    try:
        return str(UUID(value))
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail="Invalid UUID",
        ) from exc


@app.get("/")
def root():
    return {
        "application": settings.app_name,
        "version": settings.app_version,
        "message": "ThreatLens API is running",
    }


@app.get("/api/v1/health")
def health():
    try:
        connected = check_database_connection()
    except Exception:
        connected = False

    return {
        "status": "healthy" if connected else "degraded",
        "application": settings.app_name,
        "version": settings.app_version,
        "database_connected": connected,
    }


@app.get("/api/v1/dashboard")
def dashboard(db: Session = Depends(get_db)):
    return {
        "log_sources": db.scalar(
            select(func.count()).select_from(LogSource)
        ),
        "security_events": db.scalar(
            select(func.count()).select_from(SecurityEvent)
        ),
        "incidents": db.scalar(
            select(func.count()).select_from(Incident)
        ),
        "open_incidents": db.scalar(
            select(func.count())
            .select_from(Incident)
            .where(Incident.status == "open")
        ),
    }


@app.post("/api/v1/logs/upload", status_code=201)
async def upload_logs(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="Filename is required",
        )

    # Read one byte beyond the configured maximum
    # so oversized uploads can be rejected.
    content = await file.read(
        settings.max_upload_size_bytes + 1
    )

    if len(content) > settings.max_upload_size_bytes:
        raise HTTPException(
            status_code=413,
            detail="Upload exceeds size limit",
        )

    service = LogIngestionService(db)

    try:
        return service.ingest(file.filename, content)
    except (LogIngestionError, EvidenceError) as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc


@app.get("/api/v1/logs")
def list_log_sources(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    sources = db.scalars(
        select(LogSource)
        .order_by(LogSource.imported_at.desc())
        .limit(limit)
    ).all()

    return [
        {
            "id": source.id,
            "filename": source.filename,
            "sha256_hash": source.sha256_hash,
            "file_size_bytes": source.file_size_bytes,
            "imported_at": source.imported_at,
        }
        for source in sources
    ]


@app.get("/api/v1/events")
def list_events(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    events = db.scalars(
        select(SecurityEvent)
        .order_by(SecurityEvent.timestamp.desc())
        .limit(limit)
    ).all()

    return [
        {
            "id": event.id,
            "source_id": event.source_id,
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "action": event.action,
            # Identifiers and raw_data are omitted
            # until authorization is implemented.
        }
        for event in events
    ]


@app.get("/api/v1/evidence/{source_id}/verify")
def verify_evidence(
    source_id: str,
    db: Session = Depends(get_db),
):
    service = EvidenceService(db)

    try:
        return service.verify_source(
            valid_uuid(source_id)
        )
    except EvidenceError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc


@app.post("/api/v1/detections/run")
def run_detections(
    db: Session = Depends(get_db),
):
    return DetectionService(db).create_incidents()


@app.get("/api/v1/incidents")
def list_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    incidents = db.scalars(
        select(Incident)
        .order_by(Incident.created_at.desc())
        .limit(limit)
    ).all()

    return [
        {
            "id": incident.id,
            "title": incident.title,
            "description": incident.description,
            "severity": incident.severity,
            "status": incident.status,
            "detection_rule_id": incident.detection_rule_id,
            "created_at": incident.created_at,
        }
        for incident in incidents
    ]


@app.get("/api/v1/incidents/{incident_id}/evidence")
def incident_evidence(
    incident_id: str,
    db: Session = Depends(get_db),
):
    normalized_id = valid_uuid(incident_id)

    incident = db.get(Incident, normalized_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return EvidenceService(db).get_incident_evidence(
        normalized_id
    )
app.include_router(investigations_router)