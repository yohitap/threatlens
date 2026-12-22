
"""
ThreatLens Evidence Integrity Service.

Responsibilities:
- Preserve original uploaded evidence
- Calculate SHA-256 fingerprints
- Register evidence metadata
- Verify stored file integrity
- Retrieve evidence-linked security events

This service does not:
- Parse log formats
- Determine whether an event is malicious
- Verify the truthfulness of source logs
- Provide cryptographic proof of source authenticity
"""

import hashlib
import os
import tempfile

from dataclasses import dataclass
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


# =========================================================
# Exceptions
# =========================================================

class EvidenceError(Exception):
    """Base exception for evidence-related failures."""


class EvidenceNotFoundError(EvidenceError):
    """Raised when requested evidence does not exist."""


class EvidenceIntegrityError(EvidenceError):
    """Raised when stored evidence fails integrity checks."""


class EvidenceStorageError(EvidenceError):
    """Raised when evidence cannot be safely stored."""


# =========================================================
# Result structures
# =========================================================

@dataclass(frozen=True)
class IntegrityResult:
    source_id: str
    verified: bool
    expected_hash: str
    actual_hash: str | None
    expected_size: int
    actual_size: int | None
    reason: str


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    incident_id: str
    event_id: str
    source_id: str
    evidence_label: str
    timestamp: str
    event_type: str
    relevance: str
    source_verified: bool


# =========================================================
# Evidence service
# =========================================================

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

    # -----------------------------------------------------
    # SHA-256
    # -----------------------------------------------------

    @staticmethod
    def calculate_sha256(data: bytes) -> str:
        """
        Calculate the SHA-256 hash of raw bytes.
        """
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def calculate_file_sha256(
        path: Path,
        chunk_size: int = 1024 * 1024,
    ) -> str:
        """
        Hash a file in chunks to avoid loading
        the entire file into memory.
        """
        digest = hashlib.sha256()

        with path.open("rb") as file:
            while True:
                chunk = file.read(chunk_size)

                if not chunk:
                    break

                digest.update(chunk)

        return digest.hexdigest()

    # -----------------------------------------------------
    # Evidence storage
    # -----------------------------------------------------

    def store_original_file(
        self,
        filename: str,
        content: bytes,
        file_format: str,
    ) -> LogSource:
        """
        Store original file bytes and register metadata.

        The file is stored using a content-addressed name
        derived from its SHA-256 fingerprint.

        A successful return means metadata was committed
        and the stored bytes matched the supplied content.
        """
        if not content:
            raise EvidenceStorageError(
                "Empty evidence files are not allowed"
            )

        if len(content) > self.settings.max_upload_size_bytes:
            raise EvidenceStorageError(
                "Evidence file exceeds upload size limit"
            )

        allowed = set(
            self.settings.allowed_log_extensions
        )

        extension = Path(filename).suffix.lower()

        if extension not in allowed:
            raise EvidenceStorageError(
                f"Unsupported file extension: {extension}"
            )

        normalized_format = file_format.lower().lstrip(".")

        if normalized_format != extension.lstrip("."):
            raise EvidenceStorageError(
                "File format does not match extension"
            )

        # Never use the uploaded filename as a storage path.
        safe_filename = Path(
            filename.replace("\\", "/")
        ).name

        if not safe_filename or safe_filename in (".", ".."):
            raise EvidenceStorageError(
                "Invalid evidence filename"
            )

        sha256_hash = self.calculate_sha256(content)

        destination = (
            self.storage_dir / f"{sha256_hash}.evidence"
        )

        created_file = False
        temporary_path = None

        try:
            if destination.exists():
                # Content-addressed files may already exist.
                # Verify before reusing.
                existing_hash = self.calculate_file_sha256(
                    destination
                )

                if existing_hash != sha256_hash:
                    raise EvidenceIntegrityError(
                        "Existing evidence file hash mismatch"
                    )

                if destination.stat().st_size != len(content):
                    raise EvidenceIntegrityError(
                        "Existing evidence file size mismatch"
                    )

            else:
                # Write to a temporary file first.
                # Avoid writing partially completed evidence.
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=self.storage_dir,
                    prefix=".incoming_",
                    delete=False,
                ) as temp_file:
                    temporary_path = Path(temp_file.name)
                    temp_file.write(content)
                    temp_file.flush()
                    os.fsync(temp_file.fileno())

                # Verify temporary bytes before publication.
                temp_hash = self.calculate_file_sha256(
                    temporary_path
                )

                if temp_hash != sha256_hash:
                    raise EvidenceIntegrityError(
                        "Temporary evidence verification failed"
                    )

                # Publish without replacing an existing file.
                # Hard linking fails if the destination exists.
                try:
                    os.link(
                        temporary_path,
                        destination,
                    )
                    created_file = True

                except FileExistsError:
                    # Another process may have stored
                    # the same content concurrently.
                    if (
                        self.calculate_file_sha256(destination)
                        != sha256_hash
                    ):
                        raise EvidenceIntegrityError(
                            "Concurrent evidence conflict"
                        )

            source = LogSource(
                filename=safe_filename,
                file_format=normalized_format,
                sha256_hash=sha256_hash,
                storage_path=str(destination),
                file_size_bytes=len(content),
            )

            self.db.add(source)
            self.db.commit()
            self.db.refresh(source)

            return source

        except Exception:
            self.db.rollback()

            # If metadata registration failed, a newly
            # published content-addressed file may remain.
            # Retaining it avoids accidentally deleting
            # evidence used by a concurrent importer.
            raise

        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)

    # -----------------------------------------------------
    # Source lookup
    # -----------------------------------------------------

    def get_source(self, source_id: str) -> LogSource:
        """
        Retrieve a registered log source by UUID.
        """
        try:
            normalized_id = str(UUID(source_id))
        except ValueError as exc:
            raise EvidenceNotFoundError(
                "Invalid source identifier"
            ) from exc

        source = self.db.get(
            LogSource,
            normalized_id,
        )

        if source is None:
            raise EvidenceNotFoundError(
                f"Log source not found: {normalized_id}"
            )

        return source

    # -----------------------------------------------------
    # Integrity verification
    # -----------------------------------------------------

    def verify_source(
        self,
        source_id: str,
    ) -> IntegrityResult:
        """
        Verify a stored source against registered metadata.
        """
        source = self.get_source(source_id)

        expected_hash = source.sha256_hash
        expected_size = source.file_size_bytes

        expected_path = (
            self.storage_dir
            / f"{expected_hash}.evidence"
        )

        registered_path = Path(
            source.storage_path
        ).resolve()

        if registered_path != expected_path:
            return IntegrityResult(
                source_id=source.id,
                verified=False,
                expected_hash=expected_hash,
                actual_hash=None,
                expected_size=expected_size,
                actual_size=None,
                reason="Registered storage path mismatch",
            )

        if not expected_path.is_file():
            return IntegrityResult(
                source_id=source.id,
                verified=False,
                expected_hash=expected_hash,
                actual_hash=None,
                expected_size=expected_size,
                actual_size=None,
                reason="Evidence file missing",
            )

        actual_size = expected_path.stat().st_size

        actual_hash = self.calculate_file_sha256(
            expected_path
        )

        verified = (
            actual_hash == expected_hash
            and actual_size == expected_size
        )

        return IntegrityResult(
            source_id=source.id,
            verified=verified,
            expected_hash=expected_hash,
            actual_hash=actual_hash,
            expected_size=expected_size,
            actual_size=actual_size,
            reason=(
                "Evidence integrity verified"
                if verified
                else "Evidence integrity mismatch"
            ),
        )

    # -----------------------------------------------------
    # Incident evidence registration
    # -----------------------------------------------------

    def link_event_to_incident(
        self,
        incident_id: str,
        event_id: str,
        evidence_label: str,
        relevance: str,
    ) -> IncidentEvidence:
        """
        Link an existing event to an existing incident.

        This does not duplicate or modify the original
        event. It creates an evidence reference.
        """
        incident = self.db.get(
            Incident,
            str(UUID(incident_id)),
        )

        if incident is None:
            raise EvidenceNotFoundError(
                "Incident not found"
            )

        event = self.db.get(
            SecurityEvent,
            str(UUID(event_id)),
        )

        if event is None:
            raise EvidenceNotFoundError(
                "Security event not found"
            )

        existing = self.db.scalar(
            select(IncidentEvidence).where(
                IncidentEvidence.incident_id == incident.id,
                IncidentEvidence.event_id == event.id,
            )
        )

        if existing is not None:
            return existing

        link = IncidentEvidence(
            incident_id=incident.id,
            event_id=event.id,
            evidence_label=evidence_label,
            relevance=relevance,
        )

        try:
            self.db.add(link)
            self.db.commit()
            self.db.refresh(link)
            return link

        except Exception:
            self.db.rollback()
            raise

    # -----------------------------------------------------
    # Evidence retrieval
    # -----------------------------------------------------

    def get_incident_evidence(
        self,
        incident_id: str,
    ) -> list[EvidenceRecord]:
        """
        Retrieve evidence references for an incident.

        Each record includes source integrity status.
        """
        normalized_id = str(UUID(incident_id))

        links = self.db.scalars(
            select(IncidentEvidence)
            .where(
                IncidentEvidence.incident_id
                == normalized_id
            )
            .order_by(
                IncidentEvidence.evidence_label
            )
        ).all()

        records = []
        verification_cache = {}

        for link in links:
            event = link.event

            if event.source_id not in verification_cache:
                verification_cache[event.source_id] = (
                    self.verify_source(event.source_id)
                )

            integrity = verification_cache[
                event.source_id
            ]

            records.append(
                EvidenceRecord(
                    evidence_id=link.id,
                    incident_id=link.incident_id,
                    event_id=event.id,
                    source_id=event.source_id,
                    evidence_label=link.evidence_label,
                    timestamp=event.timestamp.isoformat(),
                    event_type=event.event_type,
                    relevance=link.relevance,
                    source_verified=integrity.verified,
                )
            )

        return records
