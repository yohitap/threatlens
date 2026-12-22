import csv
import io
import json

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.models import SecurityEvent
from app.schemas import SecurityEventCreate
from app.services.evidence_service import EvidenceService


class LogIngestionError(Exception):
    pass


class LogIngestionService:
    FIELD_ALIASES = {
        "timestamp": ("timestamp", "time", "datetime"),
        "event_type": ("event_type", "type", "event"),
        "username": ("username", "user", "account"),
        "source_ip": ("source_ip", "ip", "ip_address", "src_ip"),
        "hostname": ("hostname", "host", "computer"),
        "action": ("action", "status", "result"),
        "resource": ("resource", "path", "target"),
    }

    def __init__(self, db: Session):
        self.db = db
        self.evidence = EvidenceService(db)

    @staticmethod
    def parse_timestamp(value: Any) -> datetime:
        if isinstance(value, datetime):
            timestamp = value

        elif isinstance(value, str):
            cleaned = value.strip()

            if cleaned.endswith("Z"):
                cleaned = cleaned[:-1] + "+00:00"

            try:
                timestamp = datetime.fromisoformat(cleaned)
            except ValueError as exc:
                raise ValueError(
                    "Timestamp must be ISO 8601"
                ) from exc

        else:
            raise ValueError(
                "Timestamp must be a string"
            )

        if (
            timestamp.tzinfo is None
            or timestamp.utcoffset() is None
        ):
            raise ValueError(
                "Timestamp must include a timezone"
            )

        return timestamp.astimezone(timezone.utc)

    @classmethod
    def normalize_event(cls, raw: dict) -> dict:
        normalized = {}

        for canonical, aliases in cls.FIELD_ALIASES.items():
            value = None

            for alias in aliases:
                if alias in raw:
                    value = raw[alias]
                    break

            normalized[canonical] = value

        normalized["timestamp"] = cls.parse_timestamp(
            normalized["timestamp"]
        )

        if not normalized["event_type"]:
            raise ValueError(
                "Missing event_type"
            )

        normalized["raw_data"] = raw

        validated = SecurityEventCreate.model_validate(
            normalized
        )

        return validated.model_dump(mode="python")

    @staticmethod
    def parse_file(
        filename: str,
        content: bytes,
    ) -> list[dict]:
        extension = Path(filename).suffix.lower()

        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise LogIngestionError(
                "File must use UTF-8 encoding"
            ) from exc

        if extension == ".json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise LogIngestionError(
                    "Invalid JSON document"
                ) from exc

            if isinstance(data, dict):
                data = data.get("events")

            if not isinstance(data, list):
                raise LogIngestionError(
                    "JSON must contain an event list"
                )

            return data

        if extension == ".csv":
            try:
                reader = csv.DictReader(
                    io.StringIO(text),
                    strict=True,
                )

                if not reader.fieldnames:
                    raise LogIngestionError(
                        "CSV header is missing"
                    )

                if None in reader.fieldnames:
                    raise LogIngestionError(
                        "CSV contains an empty column name"
                    )

                rows = list(reader)

                if any(None in row for row in rows):
                    raise LogIngestionError(
                        "CSV row contains extra columns"
                    )

                return rows

            except csv.Error as exc:
                raise LogIngestionError(
                    f"Invalid CSV: {exc}"
                ) from exc

        raise LogIngestionError(
            "Only CSV and JSON ingestion is implemented"
        )

    def ingest(
        self,
        filename: str,
        content: bytes,
    ) -> dict:
        extension = Path(filename).suffix.lower()

        if extension not in (".csv", ".json"):
            raise LogIngestionError(
                "Upload a CSV or JSON file"
            )

        if not content:
            raise LogIngestionError(
                "Cannot ingest an empty file"
            )

        if (
            len(content)
            > self.evidence.settings.max_upload_size_bytes
        ):
            raise LogIngestionError(
                "File exceeds upload size limit"
            )

        rows = self.parse_file(filename, content)

        if not rows:
            raise LogIngestionError(
                "No events found in file"
            )

        # Validate before creating database records.
        accepted = []
        errors = []

        for index, row in enumerate(rows, start=1):
            if not isinstance(row, dict):
                errors.append(
                    f"Record {index}: expected JSON object"
                )
                continue

            try:
                normalized = self.normalize_event(row)
                accepted.append((index, normalized))

            except (ValueError, ValidationError, TypeError) as exc:
                errors.append(
                    f"Record {index}: {str(exc)[:300]}"
                )

        if not accepted:
            raise LogIngestionError(
                "No valid events found. "
                + "; ".join(errors[:3])
            )

        try:
            source = self.evidence.store_original_file(
                filename=filename,
                content=content,
                file_format=extension.lstrip("."),
            )

            for record_number, normalized in accepted:
                event = SecurityEvent(
                    source_id=source.id,
                    source_record_number=record_number,
                    **normalized,
                )
                self.db.add(event)

            self.db.commit()

            return {
                "source_id": source.id,
                "filename": source.filename,
                "sha256_hash": source.sha256_hash,
                "total_records": len(rows),
                "imported_records": len(accepted),
                "rejected_records": len(errors),
                "errors": errors[:100],
            }

        except Exception:
            self.db.rollback()
            raise
