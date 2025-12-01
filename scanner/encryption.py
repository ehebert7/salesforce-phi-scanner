"""
Field-level encryption status checker for PHI Scanner.

Compares PHI fields against Shield Platform Encryption status to identify gaps.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Any

from .connection import SalesforceConnection
from .metadata import FieldInfo, ObjectInfo
from .categorizer import PHIAssessment


@dataclass
class EncryptionStatus:
    """Encryption status for a field."""
    field: FieldInfo
    is_encrypted: bool
    encryption_type: str  # "Shield", "Classic", "None"
    phi_risk_tier: str  # From PHIAssessment
    is_gap: bool  # True if PHI field is not encrypted
    recommendation: str  # Action recommendation


@dataclass
class EncryptionGapAnalysis:
    """Summary of encryption gap analysis."""
    total_fields: int
    total_phi_fields: int  # High + Medium risk
    encrypted_phi_fields: int
    unencrypted_phi_fields: int  # Gaps
    coverage_percentage: float
    high_risk_gaps: int  # Critical: High-risk fields not encrypted
    medium_risk_gaps: int  # Warning: Medium-risk fields not encrypted
    gaps_by_object: Dict[str, int]


class EncryptionChecker:
    """Checks field encryption status and identifies gaps."""

    def __init__(self, connection: SalesforceConnection):
        """
        Initialize encryption checker.

        Args:
            connection: Salesforce connection for API access
        """
        self.connection = connection
        self._encryption_cache: Dict[str, Dict[str, bool]] = {}

    def check_field_encryption(self, object_name: str, field_name: str) -> Dict[str, Any]:
        """
        Check if a specific field is encrypted.

        Args:
            object_name: API name of the object
            field_name: API name of the field

        Returns:
            Dict with encryption info
        """
        # Check cache first
        if object_name in self._encryption_cache:
            if field_name in self._encryption_cache[object_name]:
                return {
                    "is_encrypted": self._encryption_cache[object_name][field_name],
                    "encryption_type": "Shield" if self._encryption_cache[object_name][field_name] else "None"
                }

        # Fetch from describe API
        describe_result = self.connection.describe_object(object_name)

        if "error" in describe_result:
            return {
                "is_encrypted": False,
                "encryption_type": "Unknown",
                "error": describe_result.get("message", "Failed to describe object")
            }

        # Cache all field encryption status for this object
        if object_name not in self._encryption_cache:
            self._encryption_cache[object_name] = {}

        for field in describe_result.get("fields", []):
            fname = field.get("name", "")
            is_encrypted = field.get("encrypted", False)
            self._encryption_cache[object_name][fname] = is_encrypted

        is_encrypted = self._encryption_cache[object_name].get(field_name, False)

        return {
            "is_encrypted": is_encrypted,
            "encryption_type": self._determine_encryption_type(object_name, field_name, describe_result)
        }

    def _determine_encryption_type(
        self,
        object_name: str,
        field_name: str,
        describe_result: Dict[str, Any]
    ) -> str:
        """Determine the type of encryption applied to a field."""
        for field in describe_result.get("fields", []):
            if field.get("name") == field_name:
                if field.get("encrypted", False):
                    # Check field type for classic encrypted text
                    if field.get("type") == "encryptedstring":
                        return "Classic"
                    return "Shield"
                return "None"
        return "Unknown"

    def get_object_encryption_status(self, obj: ObjectInfo) -> Dict[str, EncryptionStatus]:
        """
        Get encryption status for all fields in an object.

        Args:
            obj: ObjectInfo with fields

        Returns:
            Dict mapping field name to EncryptionStatus
        """
        results = {}

        # Fetch describe once for the object
        describe_result = self.connection.describe_object(obj.api_name)

        if "error" in describe_result:
            # Return empty status for all fields
            for field in obj.fields:
                results[field.api_name] = EncryptionStatus(
                    field=field,
                    is_encrypted=False,
                    encryption_type="Unknown",
                    phi_risk_tier="Unknown",
                    is_gap=False,
                    recommendation="Unable to check - API error"
                )
            return results

        # Build lookup for field encryption status
        field_encryption = {}
        for field_data in describe_result.get("fields", []):
            fname = field_data.get("name", "")
            is_encrypted = field_data.get("encrypted", False)
            ftype = field_data.get("type", "")

            enc_type = "None"
            if is_encrypted:
                enc_type = "Classic" if ftype == "encryptedstring" else "Shield"

            field_encryption[fname] = {
                "is_encrypted": is_encrypted,
                "encryption_type": enc_type
            }

        # Create EncryptionStatus for each field
        for field in obj.fields:
            enc_info = field_encryption.get(field.api_name, {
                "is_encrypted": False,
                "encryption_type": "Unknown"
            })

            results[field.api_name] = EncryptionStatus(
                field=field,
                is_encrypted=enc_info["is_encrypted"],
                encryption_type=enc_info["encryption_type"],
                phi_risk_tier="Unknown",  # Will be populated later
                is_gap=False,  # Will be populated later
                recommendation=""  # Will be populated later
            )

        return results

    def analyze_encryption_gaps(
        self,
        objects: List[ObjectInfo],
        assessments: Dict[str, List[PHIAssessment]],
        progress_callback: Optional[callable] = None
    ) -> tuple[Dict[str, List[EncryptionStatus]], EncryptionGapAnalysis]:
        """
        Analyze encryption gaps across all objects.

        Compares PHI field assessments against actual encryption status.

        Args:
            objects: List of ObjectInfo to analyze
            assessments: Dict of object name -> PHIAssessment list
            progress_callback: Optional callback(object_name, index, total)

        Returns:
            Tuple of (encryption_status_by_object, gap_analysis_summary)
        """
        all_status: Dict[str, List[EncryptionStatus]] = {}

        total_fields = 0
        total_phi_fields = 0
        encrypted_phi_fields = 0
        unencrypted_phi_fields = 0
        high_risk_gaps = 0
        medium_risk_gaps = 0
        gaps_by_object: Dict[str, int] = {}

        for i, obj in enumerate(objects):
            if progress_callback:
                progress_callback(obj.api_name, i + 1, len(objects))

            # Get encryption status for this object
            enc_status = self.get_object_encryption_status(obj)

            # Get PHI assessments for this object
            obj_assessments = {
                a.field.api_name: a
                for a in assessments.get(obj.api_name, [])
            }

            object_statuses = []
            object_gaps = 0

            for field in obj.fields:
                total_fields += 1

                status = enc_status.get(field.api_name)
                if not status:
                    continue

                assessment = obj_assessments.get(field.api_name)
                risk_tier = assessment.risk_tier if assessment else "None"

                # Update status with PHI info
                status.phi_risk_tier = risk_tier

                # Check if this is a gap (PHI field that's not encrypted)
                is_phi = risk_tier in ["High", "Medium"]
                is_gap = is_phi and not status.is_encrypted

                status.is_gap = is_gap
                status.recommendation = self._get_recommendation(status, risk_tier)

                # Update statistics
                if is_phi:
                    total_phi_fields += 1
                    if status.is_encrypted:
                        encrypted_phi_fields += 1
                    else:
                        unencrypted_phi_fields += 1
                        if risk_tier == "High":
                            high_risk_gaps += 1
                        elif risk_tier == "Medium":
                            medium_risk_gaps += 1
                        object_gaps += 1

                object_statuses.append(status)

            all_status[obj.api_name] = object_statuses
            if object_gaps > 0:
                gaps_by_object[obj.api_name] = object_gaps

        # Calculate coverage
        coverage_pct = 0.0
        if total_phi_fields > 0:
            coverage_pct = (encrypted_phi_fields / total_phi_fields) * 100

        analysis = EncryptionGapAnalysis(
            total_fields=total_fields,
            total_phi_fields=total_phi_fields,
            encrypted_phi_fields=encrypted_phi_fields,
            unencrypted_phi_fields=unencrypted_phi_fields,
            coverage_percentage=round(coverage_pct, 1),
            high_risk_gaps=high_risk_gaps,
            medium_risk_gaps=medium_risk_gaps,
            gaps_by_object=gaps_by_object
        )

        return all_status, analysis

    def _get_recommendation(self, status: EncryptionStatus, risk_tier: str) -> str:
        """Get action recommendation based on encryption status and risk tier."""
        if status.is_encrypted:
            return f"Already encrypted ({status.encryption_type})"

        if risk_tier == "High":
            return "CRITICAL: Enable Shield Platform Encryption immediately"
        elif risk_tier == "Medium":
            return "WARNING: Review and enable encryption"
        elif risk_tier == "Low":
            return "REVIEW: Consider encryption based on data content"
        else:
            return "No action needed"

    def get_gaps_only(
        self,
        encryption_status: Dict[str, List[EncryptionStatus]]
    ) -> Dict[str, List[EncryptionStatus]]:
        """
        Filter to return only encryption gaps.

        Args:
            encryption_status: Full encryption status dict

        Returns:
            Dict with only fields that have gaps
        """
        gaps_only = {}

        for obj_name, statuses in encryption_status.items():
            obj_gaps = [s for s in statuses if s.is_gap]
            if obj_gaps:
                gaps_only[obj_name] = obj_gaps

        return gaps_only

    def format_gap_summary(self, analysis: EncryptionGapAnalysis) -> str:
        """
        Format gap analysis as readable text.

        Args:
            analysis: EncryptionGapAnalysis result

        Returns:
            Formatted string summary
        """
        lines = [
            "=" * 50,
            "ENCRYPTION GAP ANALYSIS SUMMARY",
            "=" * 50,
            "",
            f"Total Fields Scanned: {analysis.total_fields}",
            f"PHI Fields Identified: {analysis.total_phi_fields}",
            "",
            "ENCRYPTION COVERAGE:",
            f"  Encrypted PHI Fields: {analysis.encrypted_phi_fields}",
            f"  Unencrypted PHI Fields: {analysis.unencrypted_phi_fields}",
            f"  Coverage: {analysis.coverage_percentage}%",
            "",
            "GAPS BY RISK LEVEL:",
            f"  HIGH RISK GAPS: {analysis.high_risk_gaps} (Critical)",
            f"  Medium Risk Gaps: {analysis.medium_risk_gaps} (Warning)",
            ""
        ]

        if analysis.gaps_by_object:
            lines.append("GAPS BY OBJECT:")
            for obj_name, gap_count in sorted(
                analysis.gaps_by_object.items(),
                key=lambda x: x[1],
                reverse=True
            ):
                lines.append(f"  {obj_name}: {gap_count} gaps")

        lines.append("")
        lines.append("=" * 50)

        return "\n".join(lines)
