"""
Compatibility module for ThreatLens detection.

The implementation lives in:
app.services.detection_service
"""

from app.services.detection_service import (
    RULE_ID,
    DetectionService,
)

__all__ = ["RULE_ID", "DetectionService"]
