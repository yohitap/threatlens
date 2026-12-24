"""
ThreatLens FastAPI Application

Features:
- Database initialization
- Health monitoring
- Dashboard statistics
- CSV/JSON log ingestion
- Security event retrieval
- Evidence integrity verification
- Brute-force detection
- Incident management
- Investigation creation
- Investigation self-audit
- Investigation replay
"""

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

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings

from app.db import (
    check_database_connection,
    close_database,
    get_db,
    init_db,
)

from app.models import (
    Incident,
    LogSource,
    SecurityEvent,
)

from app.services.detection_service import DetectionService

from app.services.evidence_service import (
    EvidenceError,
    EvidenceService,
)

from app.services.log_ingestion_service import (
    LogIngestionError,
    LogIngestionService,
)

# Investigation, self-audit, and replay routes
from app.routers.investigations import (
    router as investigations_router,
)


# =========================================================
# Application configuration
# =========================================================

settings = get_settings()


# =========================================================
# Application lifespan
# =========================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Initialize database on startup and dispose
    of connections during shutdown.
    """
    init_db()

    yield

    close_database()


# =========================================================
# FastAPI application
# =========================================================

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "ThreatLens - Evidence-driven, privacy-first "
        "cybersecurity investigation platform"
    ),
    lifespan=lifespan,
)


# =========================================================
# CORS middleware
# =========================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


# =========================================================
# Utility functions
# =========================================================

def valid_uuid(value: str) -> str:
    """
    Validate and normalize a UUID.
    """
    try:
        return str(UUID(value))

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail="Invalid UUID",
        ) from exc


# =========================================================
# Root endpoint
# =========================================================

@app.get("/", tags=["General"])
def root():
    return {
        "application": settings.app_name,
        "version": settings.app_version,
        "message": "ThreatLens API is running",
    }


# =========================================================
# Health endpoint
# =========================================================

@app.get("/api/v1/health", tags=["General"])
def health():
    try:
        connected = check_database_connection()

    except Exception:
        connected = False

    return {
        "status": (
            "healthy"
            if connected
            else "degraded"
        ),
        "application": settings.app_name,
        "version": settings.app_version,
        "database_connected": connected,
    }


# =========================================================
# Dashboard endpoint
# =========================================================

@app.get("/api/v1/dashboard", tags=["Dashboard"])
def dashboard(
    db: Session = Depends(get_db),
):
    total_sources = db.scalar(
        select(func.count()).select_from(LogSource)
    )

    total_events = db.scalar(
        select(func.count()).select_from(SecurityEvent)
    )

    total_incidents = db.scalar(
        select(func.count()).select_from(Incident)
    )

    open_incidents = db.scalar(
        select(func.count())
        .select_from(Incident)
        .where(Incident.status == "open")
    )

    return {
        "log_sources": total_sources,
        "security_events": total_events,
        "incidents": total_incidents,
        "open_incidents": open_incidents,
    }


# =========================================================
# Log ingestion endpoint
# =========================================================

@app.post(
    "/api/v1/logs/upload",
    status_code=201,
    tags=["Log Ingestion"],
)
async def upload_logs(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """
    Upload CSV or JSON security logs.

    Original bytes are preserved, hashed,
    and linked to normalized security events.
    """
    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="Filename is required",
        )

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
        result = service.ingest(
            filename=file.filename,
            content=content,
        )

        return result

    except (LogIngestionError, EvidenceError) as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc


# =========================================================
# List uploaded log sources
# =========================================================

@app.get(
    "/api/v1/logs",
    tags=["Log Ingestion"],
)
def list_log_sources(
    limit: int = Query(
        default=50,
        ge=1,
        le=200,
    ),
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
            "file_format": source.file_format,
            "sha256_hash": source.sha256_hash,
            "file_size_bytes": source.file_size_bytes,
            "imported_at": source.imported_at,
        }
        for source in sources
    ]


# =========================================================
# Security events endpoint
# =========================================================

@app.get(
    "/api/v1/events",
    tags=["Security Events"],
)
def list_events(
    limit: int = Query(
        default=50,
        ge=1,
        le=200,
    ),
    db: Session = Depends(get_db),
):
    """
    Return security events without raw log data.

    Detailed identifiers and raw evidence will
    require authorization in a later module.
    """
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
        }
        for event in events
    ]


# =========================================================
# Evidence integrity verification
# =========================================================

@app.get(
    "/api/v1/evidence/{source_id}/verify",
    tags=["Evidence"],
)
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


# =========================================================
# Detection engine
# =========================================================

@app.post(
    "/api/v1/detections/run",
    tags=["Detection"],
)
def run_detections(
    db: Session = Depends(get_db),
):
    """
    Run deterministic security detection rules.

    Current rule:
    TL-AUTH-001 - Repeated failed authentications.
    """
    service = DetectionService(db)

    return service.create_incidents()


# =========================================================
# Incident listing
# =========================================================

@app.get(
    "/api/v1/incidents",
    tags=["Incidents"],
)
def list_incidents(
    limit: int = Query(
        default=50,
        ge=1,
        le=200,
    ),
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
            "detection_rule_id": (
                incident.detection_rule_id
            ),
            "created_at": incident.created_at,
        }
        for incident in incidents
    ]


# =========================================================
# Incident evidence endpoint
# =========================================================

@app.get(
    "/api/v1/incidents/{incident_id}/evidence",
    tags=["Evidence"],
)
def incident_evidence(
    incident_id: str,
    db: Session = Depends(get_db),
):
    normalized_id = valid_uuid(incident_id)

    incident = db.get(
        Incident,
        normalized_id,
    )

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    service = EvidenceService(db)

    return service.get_incident_evidence(
        normalized_id
    )


# =========================================================
# Investigation router
# =========================================================

# Adds:
#
# POST /api/v1/investigations/incidents/{incident_id}
# GET  /api/v1/investigations/{investigation_id}
# GET  /api/v1/investigations/{investigation_id}/audit
# GET  /api/v1/investigations/{investigation_id}/replay

app.include_router(investigations_router)
