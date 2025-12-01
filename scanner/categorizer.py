"""
PHI field categorization and risk assessment.

Classifies fields into risk tiers and provides encryption recommendations.
"""

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .config import load_patterns, get_builtin_patterns
from .metadata import FieldInfo


@dataclass
class PHIAssessment:
    """PHI assessment result for a field."""
    field: FieldInfo
    risk_tier: str  # "High", "Medium", "Low", "None"
    phi_assessment: str  # "Confirmed PHI", "Likely PHI", "Review Needed", "Not PHI"
    encryption_recommendation: str  # "Deterministic", "Probabilistic", "Review", "None"
    encryption_notes: str
    matched_patterns: List[str]


class PHICategorizer:
    """Categorizes fields by PHI risk level."""

    def __init__(self, patterns_file: Optional[str] = None):
        """
        Initialize categorizer with patterns.

        Args:
            patterns_file: Path to custom patterns JSON file
        """
        self.patterns = load_patterns(patterns_file)
        self._compile_patterns()

    def _compile_patterns(self):
        """Pre-compile regex patterns for performance."""
        self._tier1_patterns = [
            (p, re.compile(p, re.IGNORECASE))
            for p in self.patterns.get("tier1_high", [])
        ]
        self._tier2_patterns = [
            (p, re.compile(p, re.IGNORECASE))
            for p in self.patterns.get("tier2_medium", [])
        ]
        self._tier3_patterns = [
            (p, re.compile(p, re.IGNORECASE))
            for p in self.patterns.get("tier3_low", [])
        ]

    def categorize_field(self, field: FieldInfo) -> PHIAssessment:
        """
        Categorize a single field for PHI risk.

        Args:
            field: FieldInfo to categorize

        Returns:
            PHIAssessment with risk tier and recommendations
        """
        field_name = field.api_name
        matched_patterns = []

        # Check Tier 1 (High)
        for pattern_str, pattern_re in self._tier1_patterns:
            if pattern_re.search(field_name):
                matched_patterns.append(pattern_str)
                return self._create_assessment(
                    field=field,
                    risk_tier="High",
                    matched_patterns=matched_patterns
                )

        # Check Tier 2 (Medium)
        for pattern_str, pattern_re in self._tier2_patterns:
            if pattern_re.search(field_name):
                matched_patterns.append(pattern_str)
                return self._create_assessment(
                    field=field,
                    risk_tier="Medium",
                    matched_patterns=matched_patterns
                )

        # Check Tier 3 (Low)
        for pattern_str, pattern_re in self._tier3_patterns:
            if pattern_re.search(field_name):
                matched_patterns.append(pattern_str)
                return self._create_assessment(
                    field=field,
                    risk_tier="Low",
                    matched_patterns=matched_patterns
                )

        # No matches - Not PHI
        return self._create_assessment(
            field=field,
            risk_tier="None",
            matched_patterns=[]
        )

    def _create_assessment(
        self,
        field: FieldInfo,
        risk_tier: str,
        matched_patterns: List[str]
    ) -> PHIAssessment:
        """Create a PHI assessment based on risk tier."""
        field_upper = field.api_name.upper()

        # Determine PHI assessment label
        if risk_tier == "High":
            phi_assessment = "Confirmed PHI"
        elif risk_tier == "Medium":
            phi_assessment = "Likely PHI"
        elif risk_tier == "Low":
            phi_assessment = "Review Needed"
        else:
            phi_assessment = "Not PHI"

        # Determine encryption recommendation
        enc_rec, enc_notes = self._get_encryption_recommendation(field, risk_tier)

        return PHIAssessment(
            field=field,
            risk_tier=risk_tier,
            phi_assessment=phi_assessment,
            encryption_recommendation=enc_rec,
            encryption_notes=enc_notes,
            matched_patterns=matched_patterns
        )

    def _get_encryption_recommendation(
        self,
        field: FieldInfo,
        risk_tier: str
    ) -> Tuple[str, str]:
        """
        Get encryption recommendation and notes for a field.

        Returns:
            Tuple of (recommendation, notes)
        """
        field_upper = field.api_name.upper()
        enc_config = self.patterns.get("encryption_recommendations", {})
        deterministic_patterns = enc_config.get("deterministic", [])
        probabilistic_patterns = enc_config.get("probabilistic", [])

        if risk_tier == "High":
            # Check if deterministic encryption is appropriate
            for pattern in deterministic_patterns:
                if pattern.upper() in field_upper:
                    return (
                        "Encrypt - Deterministic",
                        self._get_encryption_notes(field_upper, "deterministic")
                    )
            return (
                "Encrypt - Probabilistic",
                self._get_encryption_notes(field_upper, "probabilistic")
            )

        elif risk_tier == "Medium":
            return (
                "Review & Encrypt",
                self._get_encryption_notes(field_upper, "review")
            )

        elif risk_tier == "Low":
            return (
                "Review",
                "Review field usage and data content"
            )

        else:
            return (
                "No Encryption",
                "Field name doesn't indicate PHI content"
            )

    def _get_encryption_notes(self, field_upper: str, enc_type: str) -> str:
        """Get contextual notes for encryption recommendation."""
        if "SSN" in field_upper or "SOCIAL" in field_upper:
            return "SSN is direct HIPAA identifier, use deterministic for matching"
        elif "BIRTH" in field_upper or "DOB" in field_upper:
            return "Date of birth is HIPAA identifier when with health data"
        elif "MEDICAL" in field_upper or "HEALTH" in field_upper:
            return "Medical/health information is core PHI"
        elif "INSURANCE" in field_upper:
            return "Insurance information is PHI under HIPAA"
        elif "DIAGNOSIS" in field_upper or "TREATMENT" in field_upper:
            return "Clinical data requires encryption"
        elif "PHONE" in field_upper or "MOBILE" in field_upper:
            return "Contact info may be PHI when linked to health data"
        elif "EMAIL" in field_upper:
            return "Email may be PHI when linked to health data"
        elif "ADDRESS" in field_upper or "STREET" in field_upper:
            return "Geographic data smaller than state is PHI"
        elif enc_type == "deterministic":
            return "Use deterministic encryption for searchable fields"
        elif enc_type == "probabilistic":
            return "Use probabilistic encryption for text fields"
        else:
            return "Review field usage and data content"

    def categorize_fields(self, fields: List[FieldInfo]) -> List[PHIAssessment]:
        """
        Categorize multiple fields.

        Args:
            fields: List of FieldInfo to categorize

        Returns:
            List of PHIAssessment results
        """
        return [self.categorize_field(f) for f in fields]

    def get_summary_stats(self, assessments: List[PHIAssessment]) -> Dict[str, int]:
        """
        Get summary statistics for assessments.

        Args:
            assessments: List of PHIAssessment results

        Returns:
            Dict with counts by tier
        """
        stats = {
            "total": len(assessments),
            "high": 0,
            "medium": 0,
            "low": 0,
            "none": 0,
            "needs_encryption": 0,
            "needs_review": 0
        }

        for a in assessments:
            tier_key = a.risk_tier.lower()
            if tier_key in stats:
                stats[tier_key] += 1

            if "Encrypt" in a.encryption_recommendation:
                stats["needs_encryption"] += 1
            if "Review" in a.encryption_recommendation:
                stats["needs_review"] += 1

        return stats

    def filter_by_tier(
        self,
        assessments: List[PHIAssessment],
        tiers: List[str]
    ) -> List[PHIAssessment]:
        """Filter assessments by risk tier."""
        return [a for a in assessments if a.risk_tier in tiers]

    def sort_by_risk(self, assessments: List[PHIAssessment]) -> List[PHIAssessment]:
        """Sort assessments by risk tier (High first)."""
        tier_order = {"High": 0, "Medium": 1, "Low": 2, "None": 3}
        return sorted(
            assessments,
            key=lambda a: (tier_order.get(a.risk_tier, 4), a.field.api_name)
        )
