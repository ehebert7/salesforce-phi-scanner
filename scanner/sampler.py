"""
Data sampling and masking for PHI Scanner.

Samples actual data from fields and applies masking rules.
"""

import re
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Any

from .connection import SalesforceConnection
from .metadata import FieldInfo, ObjectInfo
from .config import load_patterns


@dataclass
class SampleResult:
    """Result of sampling a field."""
    field: FieldInfo
    sampled: bool
    has_data: str  # "Yes", "No", "Error"
    record_count: int
    sample_value: str  # Masked sample
    raw_type: Optional[str] = None  # Actual data type observed
    error_message: Optional[str] = None


class DataSampler:
    """Samples data from Salesforce fields with masking."""

    def __init__(
        self,
        connection: SalesforceConnection,
        sample_limit: int = 5,
        query_timeout: int = 30,
        rate_limit_delay: float = 0.1,
        patterns_file: Optional[str] = None
    ):
        """
        Initialize data sampler.

        Args:
            connection: Salesforce connection for queries
            sample_limit: Max records to sample per field
            query_timeout: Query timeout in seconds
            rate_limit_delay: Delay between queries in seconds
            patterns_file: Path to patterns file for masking rules
        """
        self.connection = connection
        self.sample_limit = sample_limit
        self.query_timeout = query_timeout
        self.rate_limit_delay = rate_limit_delay
        self.patterns = load_patterns(patterns_file)
        self._compile_masking_patterns()

    def _compile_masking_patterns(self):
        """Compile masking regex patterns."""
        self._masking_rules = {}
        for rule_name, rule in self.patterns.get("masking_rules", {}).items():
            pattern = rule.get("pattern", "")
            mask = rule.get("mask", "[MASKED]")
            self._masking_rules[rule_name] = {
                "pattern": re.compile(pattern, re.IGNORECASE),
                "mask": mask
            }

    def sample_field(self, object_name: str, field: FieldInfo) -> SampleResult:
        """
        Sample data from a single field.

        Args:
            object_name: API name of the object
            field: Field to sample

        Returns:
            SampleResult with masked sample data
        """
        field_name = field.api_name

        # Build SOQL query
        query = f"SELECT {field_name} FROM {object_name} WHERE {field_name} != null LIMIT {self.sample_limit}"

        # Execute query
        result = self.connection.query(query, timeout=self.query_timeout)

        # Handle errors
        if "error" in result:
            # Try simpler query without WHERE clause
            simple_query = f"SELECT {field_name} FROM {object_name} LIMIT {self.sample_limit}"
            result = self.connection.query(simple_query, timeout=self.query_timeout)

            if "error" in result:
                return SampleResult(
                    field=field,
                    sampled=False,
                    has_data="Error",
                    record_count=0,
                    sample_value="",
                    error_message=result.get("message", result.get("error", "Unknown error"))[:100]
                )

        records = result.get("records", [])

        if not records:
            return SampleResult(
                field=field,
                sampled=True,
                has_data="No",
                record_count=0,
                sample_value="[No Data]"
            )

        # Get sample value and mask it
        sample_value = records[0].get(field_name)
        masked_value = self._mask_value(field_name, sample_value)

        # Check if any records have non-null data
        non_null_count = sum(1 for r in records if r.get(field_name) is not None)

        return SampleResult(
            field=field,
            sampled=True,
            has_data="Yes" if non_null_count > 0 else "No",
            record_count=non_null_count,
            sample_value=masked_value,
            raw_type=type(sample_value).__name__ if sample_value else None
        )

    def _mask_value(self, field_name: str, value: Any) -> str:
        """
        Apply masking rules to a value.

        Args:
            field_name: Field name (for pattern matching)
            value: Raw value to mask

        Returns:
            Masked string representation
        """
        if value is None:
            return "[Empty]"

        str_value = str(value)
        field_upper = field_name.upper()

        # SSN masking
        if any(x in field_upper for x in ["SSN", "SOCIAL"]):
            if len(str_value) >= 4:
                return f"XXX-XX-{str_value[-4:]}"
            return "XXX-XX-XXXX"

        # Date masking
        if any(x in field_upper for x in ["DATE", "DOB", "BIRTH"]):
            return "MM/DD/YYYY"

        # Phone masking
        if any(x in field_upper for x in ["PHONE", "MOBILE", "FAX"]):
            digits = re.sub(r'\D', '', str_value)
            if len(digits) >= 4:
                return f"XXX-XXX-{digits[-4:]}"
            return "(XXX) XXX-XXXX"

        # Email masking
        if "EMAIL" in field_upper or "@" in str_value:
            if "@" in str_value:
                domain = str_value.split("@")[-1]
                return f"***@{domain}"
            return "***@domain.com"

        # Medical/Health data masking
        if any(x in field_upper for x in ["MEDICAL", "HEALTH", "DIAGNOSIS", "TREATMENT"]):
            return f"[Medical Data - {len(str_value)} chars]"

        # Insurance masking
        if "INSURANCE" in field_upper:
            return f"[Insurance Info - {len(str_value)} chars]"

        # Address masking
        if any(x in field_upper for x in ["ADDRESS", "STREET"]):
            return f"[Address - {len(str_value)} chars]"

        # Generic long text truncation
        if len(str_value) > 50:
            return f"{str_value[:30]}... [{len(str_value)} chars]"

        # Default: show truncated value
        if len(str_value) > 20:
            return f"{str_value[:15]}..."

        return str_value

    def sample_object(
        self,
        obj: ObjectInfo,
        progress_callback: Optional[callable] = None
    ) -> List[SampleResult]:
        """
        Sample all fields for an object.

        Args:
            obj: ObjectInfo with fields to sample
            progress_callback: Optional callback(field_index, total_fields, field_name)

        Returns:
            List of SampleResult for each field
        """
        results = []
        total_fields = len(obj.fields)

        for i, field in enumerate(obj.fields):
            if progress_callback:
                progress_callback(i + 1, total_fields, field.api_name)

            result = self.sample_field(obj.api_name, field)
            results.append(result)

            # Rate limiting
            if self.rate_limit_delay > 0:
                time.sleep(self.rate_limit_delay)

        return results

    def sample_all_objects(
        self,
        objects: List[ObjectInfo],
        progress_callback: Optional[callable] = None
    ) -> Dict[str, List[SampleResult]]:
        """
        Sample all fields for multiple objects.

        Args:
            objects: List of ObjectInfo to sample
            progress_callback: Optional callback(object_name, object_index, total_objects)

        Returns:
            Dict mapping object name to list of SampleResult
        """
        all_results = {}
        total_objects = len(objects)

        for i, obj in enumerate(objects):
            if progress_callback:
                progress_callback(obj.api_name, i + 1, total_objects)

            results = self.sample_object(obj)
            all_results[obj.api_name] = results

        return all_results

    def get_sampling_stats(self, results: Dict[str, List[SampleResult]]) -> Dict[str, Any]:
        """
        Get statistics about sampling results.

        Args:
            results: Dict of object -> SampleResult lists

        Returns:
            Statistics dict
        """
        total_fields = 0
        sampled_count = 0
        with_data_count = 0
        error_count = 0

        for obj_name, obj_results in results.items():
            for r in obj_results:
                total_fields += 1
                if r.sampled:
                    sampled_count += 1
                if r.has_data == "Yes":
                    with_data_count += 1
                if r.has_data == "Error":
                    error_count += 1

        return {
            "total_fields": total_fields,
            "sampled": sampled_count,
            "with_data": with_data_count,
            "errors": error_count,
            "sampling_rate": (sampled_count / total_fields * 100) if total_fields > 0 else 0,
            "data_rate": (with_data_count / sampled_count * 100) if sampled_count > 0 else 0
        }
