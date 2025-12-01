"""
Pydantic models and database schema for PHI Scanner Web UI.
"""

import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any
from enum import Enum
from pydantic import BaseModel, Field


# Enums
class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class OutputFormat(str, Enum):
    EXCEL = "excel"
    CSV = "csv"
    JSON = "json"


class RiskTier(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    NONE = "None"


# Request Models
class ScanRequest(BaseModel):
    """Request to start a new scan."""
    org_alias: str = Field(..., description="SF CLI org alias")
    objects: Optional[List[str]] = Field(None, description="Objects to scan (None = all)")
    output_format: OutputFormat = Field(OutputFormat.EXCEL, description="Output format")
    check_encryption: bool = Field(False, description="Include encryption gap analysis")
    sample_data: bool = Field(True, description="Sample actual data from fields")


class ObjectSelectionRequest(BaseModel):
    """Request for object selection."""
    org_alias: str
    selected_objects: List[str]


# Response Models
class OrgInfo(BaseModel):
    """Salesforce org information."""
    alias: str
    username: str
    org_id: str
    instance_url: str
    is_default: bool = False


class ObjectSummary(BaseModel):
    """Summary of a Salesforce object."""
    api_name: str
    label: str
    is_custom: bool
    field_count: int = 0


class FieldResult(BaseModel):
    """Scan result for a single field."""
    field_name: str
    field_label: str
    field_type: str
    risk_tier: RiskTier
    phi_assessment: str
    encryption_recommendation: str
    encryption_notes: str
    is_encrypted: bool = False
    encryption_type: str = "None"
    is_gap: bool = False
    has_data: str = "Unknown"
    sample_value: str = ""


class ObjectResult(BaseModel):
    """Scan result for an object."""
    api_name: str
    label: str
    is_custom: bool
    field_count: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    encryption_gaps: int = 0
    fields: List[FieldResult] = []


class ScanSummary(BaseModel):
    """Summary of a completed scan."""
    scan_id: str
    org_alias: str
    org_name: str
    status: ScanStatus
    started_at: datetime
    completed_at: Optional[datetime] = None
    total_objects: int = 0
    total_fields: int = 0
    high_risk_fields: int = 0
    medium_risk_fields: int = 0
    low_risk_fields: int = 0
    encryption_gaps: int = 0
    output_file: Optional[str] = None
    error_message: Optional[str] = None


class ScanProgress(BaseModel):
    """Progress update during scan."""
    scan_id: str
    status: ScanStatus
    current_phase: str  # "connecting", "metadata", "categorizing", "sampling", "reporting"
    progress_percent: float
    current_object: Optional[str] = None
    objects_completed: int = 0
    total_objects: int = 0
    message: str = ""


class ScanDetailResponse(BaseModel):
    """Full scan details with results."""
    summary: ScanSummary
    objects: List[ObjectResult] = []


class EncryptionGapSummary(BaseModel):
    """Summary of encryption gaps."""
    total_phi_fields: int
    encrypted_phi_fields: int
    unencrypted_phi_fields: int
    coverage_percentage: float
    high_risk_gaps: int
    medium_risk_gaps: int
    gaps_by_object: Dict[str, int]


# Database Management
class Database:
    """SQLite database for scan history."""

    def __init__(self, db_path: str = "phi_scanner.db"):
        """Initialize database connection."""
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """Create tables if they don't exist."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Scans table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                org_alias TEXT NOT NULL,
                org_name TEXT,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                total_objects INTEGER DEFAULT 0,
                total_fields INTEGER DEFAULT 0,
                high_risk_fields INTEGER DEFAULT 0,
                medium_risk_fields INTEGER DEFAULT 0,
                low_risk_fields INTEGER DEFAULT 0,
                encryption_gaps INTEGER DEFAULT 0,
                output_file TEXT,
                error_message TEXT,
                config_json TEXT
            )
        """)

        # Scan results table (stores JSON for simplicity)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                object_name TEXT NOT NULL,
                results_json TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
            )
        """)

        conn.commit()
        conn.close()

    def create_scan(self, scan_id: str, org_alias: str) -> ScanSummary:
        """Create a new scan record."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        now = datetime.now().isoformat()

        cursor.execute("""
            INSERT INTO scans (scan_id, org_alias, status, started_at)
            VALUES (?, ?, ?, ?)
        """, (scan_id, org_alias, ScanStatus.PENDING.value, now))

        conn.commit()
        conn.close()

        return ScanSummary(
            scan_id=scan_id,
            org_alias=org_alias,
            org_name=org_alias,
            status=ScanStatus.PENDING,
            started_at=datetime.fromisoformat(now)
        )

    def update_scan(self, scan_id: str, **kwargs):
        """Update scan record."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Build update query
        set_clauses = []
        values = []
        for key, value in kwargs.items():
            if value is not None:
                set_clauses.append(f"{key} = ?")
                if isinstance(value, datetime):
                    values.append(value.isoformat())
                elif isinstance(value, Enum):
                    values.append(value.value)
                else:
                    values.append(value)

        if set_clauses:
            values.append(scan_id)
            query = f"UPDATE scans SET {', '.join(set_clauses)} WHERE scan_id = ?"
            cursor.execute(query, values)
            conn.commit()

        conn.close()

    def get_scan(self, scan_id: str) -> Optional[ScanSummary]:
        """Get scan by ID."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,))
        row = cursor.fetchone()
        conn.close()

        if not row:
            return None

        return ScanSummary(
            scan_id=row["scan_id"],
            org_alias=row["org_alias"],
            org_name=row["org_name"] or row["org_alias"],
            status=ScanStatus(row["status"]),
            started_at=datetime.fromisoformat(row["started_at"]),
            completed_at=datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None,
            total_objects=row["total_objects"],
            total_fields=row["total_fields"],
            high_risk_fields=row["high_risk_fields"],
            medium_risk_fields=row["medium_risk_fields"],
            low_risk_fields=row["low_risk_fields"],
            encryption_gaps=row["encryption_gaps"],
            output_file=row["output_file"],
            error_message=row["error_message"]
        )

    def get_recent_scans(self, limit: int = 20) -> List[ScanSummary]:
        """Get recent scans."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("""
            SELECT * FROM scans
            ORDER BY started_at DESC
            LIMIT ?
        """, (limit,))

        rows = cursor.fetchall()
        conn.close()

        scans = []
        for row in rows:
            scans.append(ScanSummary(
                scan_id=row["scan_id"],
                org_alias=row["org_alias"],
                org_name=row["org_name"] or row["org_alias"],
                status=ScanStatus(row["status"]),
                started_at=datetime.fromisoformat(row["started_at"]),
                completed_at=datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None,
                total_objects=row["total_objects"],
                total_fields=row["total_fields"],
                high_risk_fields=row["high_risk_fields"],
                medium_risk_fields=row["medium_risk_fields"],
                low_risk_fields=row["low_risk_fields"],
                encryption_gaps=row["encryption_gaps"],
                output_file=row["output_file"],
                error_message=row["error_message"]
            ))

        return scans

    def save_scan_results(self, scan_id: str, object_name: str, results_json: str):
        """Save scan results for an object."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO scan_results (scan_id, object_name, results_json)
            VALUES (?, ?, ?)
        """, (scan_id, object_name, results_json))

        conn.commit()
        conn.close()

    def get_scan_results(self, scan_id: str) -> Dict[str, str]:
        """Get all results for a scan."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("""
            SELECT object_name, results_json FROM scan_results
            WHERE scan_id = ?
        """, (scan_id,))

        rows = cursor.fetchall()
        conn.close()

        return {row["object_name"]: row["results_json"] for row in rows}

    def delete_scan(self, scan_id: str):
        """Delete a scan and its results."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("DELETE FROM scan_results WHERE scan_id = ?", (scan_id,))
        cursor.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))

        conn.commit()
        conn.close()
