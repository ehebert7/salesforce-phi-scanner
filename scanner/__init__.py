"""
PHI Scanner - Salesforce PHI Field Detection Tool

A modular tool for scanning Salesforce org metadata and data
to identify fields that may contain Protected Health Information (PHI)
and require encryption under HIPAA compliance.
"""

__version__ = "1.1.0"
__author__ = "Cloud Beacon Consulting"

from .config import ScanConfig
from .connection import SalesforceConnection
from .metadata import MetadataScanner
from .categorizer import PHICategorizer
from .sampler import DataSampler
from .reporter import ReportGenerator
from .interactive import interactive_object_selection
from .encryption import EncryptionChecker, EncryptionStatus, EncryptionGapAnalysis

__all__ = [
    "ScanConfig",
    "SalesforceConnection",
    "MetadataScanner",
    "PHICategorizer",
    "DataSampler",
    "ReportGenerator",
    "interactive_object_selection",
    "EncryptionChecker",
    "EncryptionStatus",
    "EncryptionGapAnalysis",
]
