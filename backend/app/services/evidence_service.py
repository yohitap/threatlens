import hashlib
import os
import tempfile

from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    Incident,
    IncidentEvidence,
    LogSource,
    SecurityEvent,
)


class EvidenceError(Exception):
    pass


class EvidenceNotFoundError(EvidenceError):
    pass


class EvidenceIntegrityError(EvidenceError):
    pass


class EvidenceStorageError(EvidenceError):
    pass


class EvidenceService:
    def __init__(self, db: Session):
        self.db = db
        self.settings = get_settings()
        self.storage_dir = (
            self.settings.evidence_storage_dir.resolve()
        )
        self.storage_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

    @staticmethod
    def calculate_sha256(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def calculate_file_sha256(
        path: Path,
        chunk_size: int = 1024 * 1024,
    ) -> str:
        digest = hashlib.sha256()

        with path.open("rb") as file:
            for chunk in iter(
                lambda: file.read(chunk_size),
                b"",
            ):
                digest.update(chunk)

        return digest.hexdigest()

    def store_original_file(
        self,
        filename: str,
        content: bytes,
        file_format: str,
    ) -> LogSource:
        if not content:
            raise EvidenceStorageError(
                "Empty evidence file"
            )

        if len(content) > self.settings.max_upload_size_bytes:
            raise EvidenceStorageError(
                "Upload exceeds size limit"
            )

        safe_name = Path(
            filename.replace("\\", "/")
        ).name

        if not safe_name or safe_name in (".", ".."):
            raise EvidenceStorageError(
                "Invalid filename"
            )

        extension = Path(safe_name).suffix.lower()

        if extension not in self.settings.allowed_log_extensions:
            raise EvidenceStorageError(
                "Unsupported file extension"
            )

        normalized_format = file_format.lower().lstrip(".")

        if normalized_format != extension.lstrip("."):
            raise EvidenceStorageError(
                "File format does not match extension"
            )

        digest = self.calculate_sha256(content)
        destination = self.storage_dir / f"{digest}.evidence"

        temporary_path = None

        try:
            if not destination.exists():
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=self.storage_dir,
                    prefix=".incoming_",
                    delete=False,
                ) as temporary:
                    temporary_path = Path(temporary.name)
                    temporary.write(content)
                    temporary.flush()
                    os.fsync(temporary.fileno())

                if (
                    self.calculate_file_sha256(temporary_path)
                    != digest
                ):
                    raise EvidenceIntegrityError(
                        "Temporary file hash mismatch"
                    )

                try:
                    os.link(temporary_path, destination)
                except FileExistsError:
                    pass

            if (
                not destination.is_file()
                or self.calculate_file_sha256(destination)
                != digest
                or destination.stat().st_size != len(content)
            ):
                raise EvidenceIntegrityError(
                    "Stored evidence verification failed"
                )

            source = LogSource(
                filename=safe_name,
                file_format=normalized_format,
                sha256_hash=digest,
                storage_path=str(destination),
                file_size_bytes=len(content),
            )

            self.db.add(source)
            self.db.flush()

            return source

        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)

    def get_source(self, source_id: str) -> LogSource:
        try:
            normalized = str(UUID(str(source_id)))
        except ValueError as exc:
            raise EvidenceNotFoundError(
                "Invalid source identifier"
            ) from exc

        source = self.db.get(LogSource, normalized)

        if source is None:
            raise EvidenceNotFoundError(
                "Log source not found"
            )

        return source

    def verify_source(self, source_id: str) -> dict:
        source = self.get_source(source_id)

        expected_path = (
            self.storage_dir
            / f"{source.sha256_hash}.evidence"
        )

        registered_path = Path(
            source.storage_path
        ).resolve()

        if registered_path != expected_path:
            return {
                "verified": False,
                "reason": "Registered path mismatch",
                "source_id": source.id,
            }

        if not expected_path.is_file():
            return {
                "verified": False,
                "reason": "Evidence file missing",
                "source_id": source.id,
            }

        actual_hash = self.calculate_file_sha256(
            expected_path
        )
        actual_size = expected_path.stat().st_size

        verified = (
            actual_hash == source.sha256_hash
            and actual_size == source.file_size_bytes
        )

        return {
            "source_id": source.id,
            "verified": verified,
            "expected_hash": source.sha256_hash,
            "actual_hash": actual_hash,
            "expected_size": source.file_size_bytes,
            "actual_size": actual_size,
            "reason": (
                "Integrity verified"
                if verified
                else "Evidence mismatch"
            ),
        }

    def link_event_to_incident(
        self,
        incident_id: str,
        event_id: str,
        evidence_label: str,
        relevance: str,
    ) -> IncidentEvidence:
        incident = self.db.get(
            Incident, str(UUID(str(incident_id)))
        )
        event = self.db.get(
            SecurityEvent, str(UUID(str(event_id)))
        )

        if incident is None or event is None:
            raise EvidenceNotFoundError(
                "Incident or event not found"
            )

        existing = self.db.scalar(
            select(IncidentEvidence).where(
                IncidentEvidence.incident_id == incident.id,
                IncidentEvidence.event_id == event.id,
            )
        )

        if existing:
            return existing

        link = IncidentEvidence(
            incident_id=incident.id,
            event_id=event.id,
            evidence_label=evidence_label,
            relevance=relevance,
        )

        self.db.add(link)
        self.db.flush()

        return link

    def get_incident_evidence(
        self,
        incident_id: str,
    ) -> list[dict]:
        normalized = str(UUID(str(incident_id)))

        links = self.db.scalars(
            select(IncidentEvidence)
            .where(
                IncidentEvidence.incident_id == normalized
            )
            .order_by(
                IncidentEvidence.evidence_label
            )
        ).all()

        results = []
        integrity_cache = {}

        for link in links:
            event = link.event

            if event.source_id not in integrity_cache:
                integrity_cache[event.source_id] = (
                    self.verify_source(event.source_id)
                )

            results.append({
                "evidence_id": link.id,
                "event_id": event.id,
                "source_id": event.source_id,
                "label": link.evidence_label,
                "relevance": link.relevance,
                "event_type": event.event_type,
                "timestamp": event.timestamp.isoformat(),
                "source_verified": integrity_cache[
                    event.source_id
                ]["verified"],
            })

        return results
