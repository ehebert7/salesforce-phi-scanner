"""
Configuration management for PHI Scanner.

Loads settings from YAML config files and supports CLI overrides.
"""

import os
import json
import yaml
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Optional


@dataclass
class ScanConfig:
    """Configuration for a PHI scan run."""

    # Org settings
    org_alias: Optional[str] = None  # SF CLI org alias
    api_version: str = "v62.0"

    # Scan mode
    mode: str = "full"  # "metadata-only", "full", or "hybrid"
    source_path: Optional[str] = None  # Path to force-app for local scanning

    # Object selection
    objects: List[str] = field(default_factory=list)  # Empty = all objects
    exclude_objects: List[str] = field(default_factory=lambda: [
        "ApexClass", "ApexTrigger", "StaticResource", "ContentVersion",
        "Attachment", "Document", "EmailMessage", "FeedItem", "FeedComment"
    ])

    # Sampling settings
    sample_limit: int = 5  # Records to sample per field
    query_timeout: int = 30  # Seconds
    rate_limit_delay: float = 0.1  # Seconds between API calls
    max_fields_per_object: int = 500  # Safety limit

    # Output settings
    output_format: str = "excel"  # "excel", "csv", "json"
    output_path: Optional[str] = None
    org_name: str = "Salesforce Org"  # For report header

    # Pattern file
    patterns_file: Optional[str] = None

    @classmethod
    def from_yaml(cls, yaml_path: str) -> "ScanConfig":
        """Load configuration from a YAML file."""
        with open(yaml_path, 'r') as f:
            data = yaml.safe_load(f) or {}

        return cls(
            org_alias=data.get('org_alias'),
            api_version=data.get('api_version', 'v62.0'),
            mode=data.get('mode', 'full'),
            source_path=data.get('source_path'),
            objects=data.get('objects', []),
            exclude_objects=data.get('exclude_objects', cls().exclude_objects),
            sample_limit=data.get('sample_limit', 5),
            query_timeout=data.get('query_timeout', 30),
            rate_limit_delay=data.get('rate_limit_delay', 0.1),
            max_fields_per_object=data.get('max_fields_per_object', 500),
            output_format=data.get('output_format', 'excel'),
            output_path=data.get('output_path'),
            org_name=data.get('org_name', 'Salesforce Org'),
            patterns_file=data.get('patterns_file'),
        )

    @classmethod
    def from_args(cls, args) -> "ScanConfig":
        """Create config from CLI arguments, with optional YAML base."""
        # Start with YAML if provided
        if hasattr(args, 'config') and args.config:
            config = cls.from_yaml(args.config)
        else:
            config = cls()

        # Override with CLI args
        if hasattr(args, 'org') and args.org:
            config.org_alias = args.org
        if hasattr(args, 'mode') and args.mode:
            config.mode = args.mode
        if hasattr(args, 'source') and args.source:
            config.source_path = args.source
        if hasattr(args, 'objects') and args.objects:
            config.objects = [o.strip() for o in args.objects.split(',')]
        if hasattr(args, 'output') and args.output:
            config.output_path = args.output
        if hasattr(args, 'format') and args.format:
            config.output_format = args.format
        if hasattr(args, 'org_name') and args.org_name:
            config.org_name = args.org_name
        if hasattr(args, 'patterns') and args.patterns:
            config.patterns_file = args.patterns

        return config

    def validate(self) -> List[str]:
        """Validate configuration and return list of errors."""
        errors = []

        if self.mode not in ['metadata-only', 'full', 'hybrid']:
            errors.append(f"Invalid mode: {self.mode}. Must be 'metadata-only', 'full', or 'hybrid'")

        if self.mode in ['full', 'hybrid'] and not self.org_alias:
            errors.append("org_alias required for 'full' or 'hybrid' mode (use --org)")

        if self.mode in ['metadata-only', 'hybrid'] and not self.source_path:
            errors.append("source_path required for 'metadata-only' or 'hybrid' mode (use --source)")

        if self.source_path and not Path(self.source_path).exists():
            errors.append(f"Source path does not exist: {self.source_path}")

        if self.output_format not in ['excel', 'csv', 'json']:
            errors.append(f"Invalid output format: {self.output_format}")

        if self.patterns_file and not Path(self.patterns_file).exists():
            errors.append(f"Patterns file does not exist: {self.patterns_file}")

        return errors


def get_default_patterns_path() -> str:
    """Get path to default patterns file."""
    return str(Path(__file__).parent.parent / "config" / "default_patterns.json")


def load_patterns(patterns_file: Optional[str] = None) -> Dict:
    """Load PHI detection patterns from JSON file."""
    path = patterns_file or get_default_patterns_path()

    if not Path(path).exists():
        # Return built-in defaults if file doesn't exist
        return get_builtin_patterns()

    with open(path, 'r') as f:
        return json.load(f)


def get_builtin_patterns() -> Dict:
    """Return built-in PHI detection patterns."""
    return {
        "tier1_high": [
            r"SSN|Social.*Security",
            r"Birth.*Date|DOB|Date.*Birth",
            r"Medical|Health|Clinical",
            r"Diagnosis|Treatment|Medication|Prescription",
            r"Insurance|Policy|Claim|Coverage",
            r"Hospital|Doctor|Physician|Provider",
            r"Surgery|Procedure|Operation",
            r"Pregnancy|Abortion|Reproductive",
            r"Genetic|Hereditary|Family.*Medical"
        ],
        "tier2_medium": [
            r"Phone|Mobile|Fax",
            r"Email",
            r"Address|Street|City|State|Zip|Postal",
            r"Name|First|Last|Middle",
            r"Emergency.*Contact",
            r"Spouse|Partner",
            r"Account.*Number|Member.*ID|Patient.*ID"
        ],
        "tier3_low": [
            r"Description|Notes|Comments|Text|Details|Summary|Narrative",
            r"History|Record",
            r"Contact",
            r"Payment|Amount|Balance|Fee"
        ],
        "masking_rules": {
            "ssn": {"pattern": r"SSN|Social.*Security", "mask": "XXX-XX-{last4}"},
            "phone": {"pattern": r"Phone|Mobile|Fax", "mask": "XXX-XXX-{last4}"},
            "email": {"pattern": r"Email", "mask": "***@{domain}"},
            "date": {"pattern": r"Date|DOB|Birth", "mask": "MM/DD/YYYY"},
            "medical": {"pattern": r"Medical|Health|Diagnosis", "mask": "[Medical Data - {length} chars]"}
        },
        "encryption_recommendations": {
            "deterministic": ["SSN", "ID", "Number", "Date", "DOB"],
            "probabilistic": ["Medical", "Health", "Diagnosis", "Treatment", "Notes", "Description"]
        }
    }
