"""
Report generation for PHI Scanner.

Generates Excel, CSV, and JSON output formats.
"""

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

from .metadata import ObjectInfo
from .categorizer import PHIAssessment
from .sampler import SampleResult

# Optional imports for encryption support
try:
    from .encryption import EncryptionStatus, EncryptionGapAnalysis
    ENCRYPTION_SUPPORT = True
except ImportError:
    ENCRYPTION_SUPPORT = False
    EncryptionStatus = None
    EncryptionGapAnalysis = None


class ReportGenerator:
    """Generates PHI scan reports in various formats."""

    # Color definitions
    COLORS = {
        "header_bg": "366092",
        "header_text": "FFFFFF",
        "high_risk": "FF6B6B",
        "medium_risk": "FFA500",
        "low_risk": "FFFF99",
        "no_risk": "C8E6C9",
        "encrypted": "90EE90",  # Light green for encrypted fields
        "gap_critical": "DC143C",  # Crimson for critical gaps
        "gap_warning": "FF8C00",  # Dark orange for warning gaps
        # Summary page styling
        "title_bg": "1F4E79",  # Dark blue for main title
        "section_header_bg": "2E75B6",  # Medium blue for section headers
        "subsection_bg": "BDD7EE",  # Light blue for subsection
        "stat_label_bg": "DEEAF6",  # Very light blue for stat labels
        "success_bg": "C6EFCE",  # Light green for success
        "warning_bg": "FFEB9C",  # Light yellow for warning
        "danger_bg": "FFC7CE",  # Light red for danger
        "teal_bg": "008080",  # Teal for definitions header
        "gold_text": "FFD700",  # Gold for emphasis
    }

    def __init__(
        self,
        org_name: str = "Salesforce Org",
        output_format: str = "excel"
    ):
        """
        Initialize report generator.

        Args:
            org_name: Organization name for report header
            output_format: Output format ("excel", "csv", "json")
        """
        self.org_name = org_name
        self.output_format = output_format

    def generate_report(
        self,
        objects: List[ObjectInfo],
        assessments: Dict[str, List[PHIAssessment]],
        samples: Optional[Dict[str, List[SampleResult]]] = None,
        output_path: Optional[str] = None,
        encryption_status: Optional[Dict[str, List[Any]]] = None,
        gap_analysis: Optional[Any] = None
    ) -> str:
        """
        Generate a report in the configured format.

        Args:
            objects: List of scanned objects
            assessments: Dict of object name -> PHIAssessment list
            samples: Optional dict of object name -> SampleResult list
            output_path: Output file path (auto-generated if None)
            encryption_status: Optional dict of object name -> EncryptionStatus list
            gap_analysis: Optional EncryptionGapAnalysis summary

        Returns:
            Path to generated report file
        """
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            ext = {"excel": "xlsx", "csv": "csv", "json": "json"}[self.output_format]
            output_path = f"PHI_Scan_Report_{timestamp}.{ext}"

        if self.output_format == "excel":
            return self._generate_excel(objects, assessments, samples, output_path,
                                       encryption_status, gap_analysis)
        elif self.output_format == "csv":
            return self._generate_csv(objects, assessments, samples, output_path,
                                     encryption_status, gap_analysis)
        elif self.output_format == "json":
            return self._generate_json(objects, assessments, samples, output_path,
                                      encryption_status, gap_analysis)
        else:
            raise ValueError(f"Unsupported format: {self.output_format}")

    def _generate_excel(
        self,
        objects: List[ObjectInfo],
        assessments: Dict[str, List[PHIAssessment]],
        samples: Optional[Dict[str, List[SampleResult]]],
        output_path: str,
        encryption_status: Optional[Dict[str, List[Any]]] = None,
        gap_analysis: Optional[Any] = None
    ) -> str:
        """Generate Excel report with summary and per-object tabs."""
        wb = Workbook()

        # Remove default sheet
        if "Sheet" in wb.sheetnames:
            wb.remove(wb["Sheet"])

        # Create summary sheet
        self._create_summary_sheet(wb, objects, assessments, samples, gap_analysis)

        # Create encryption gaps sheet if we have encryption data
        if encryption_status and gap_analysis:
            self._create_encryption_gaps_sheet(wb, objects, encryption_status, gap_analysis)

        # Create per-object sheets
        for obj in objects:
            obj_assessments = assessments.get(obj.api_name, [])
            obj_samples = samples.get(obj.api_name) if samples else None
            obj_encryption = encryption_status.get(obj.api_name) if encryption_status else None
            self._create_object_sheet(wb, obj, obj_assessments, obj_samples, obj_encryption)

        wb.save(output_path)
        return output_path

    def _create_summary_sheet(
        self,
        wb: Workbook,
        objects: List[ObjectInfo],
        assessments: Dict[str, List[PHIAssessment]],
        samples: Optional[Dict[str, List[SampleResult]]],
        gap_analysis: Optional[Any] = None
    ):
        """Create styled summary sheet matching professional audit format."""
        ws = wb.create_sheet("Summary", 0)

        # Calculate totals
        total_fields = sum(len(obj.fields) for obj in objects)
        total_high = sum(
            1 for obj_a in assessments.values()
            for a in obj_a if a.risk_tier == "High"
        )
        total_medium = sum(
            1 for obj_a in assessments.values()
            for a in obj_a if a.risk_tier == "Medium"
        )
        total_low = sum(
            1 for obj_a in assessments.values()
            for a in obj_a if a.risk_tier == "Low"
        )
        total_confirmed_phi = sum(
            1 for obj_a in assessments.values()
            for a in obj_a if a.phi_assessment == "Confirmed PHI"
        )

        # Sampling stats
        total_sampled = 0
        total_with_data = 0
        if samples:
            for obj_samples in samples.values():
                for s in obj_samples:
                    if s.sampled:
                        total_sampled += 1
                    if s.has_data == "Yes":
                        total_with_data += 1

        # Define styles
        thin_border = Border(
            left=Side(style='thin'),
            right=Side(style='thin'),
            top=Side(style='thin'),
            bottom=Side(style='thin')
        )
        thick_border = Border(
            left=Side(style='medium'),
            right=Side(style='medium'),
            top=Side(style='medium'),
            bottom=Side(style='medium')
        )

        title_fill = PatternFill("solid", start_color=self.COLORS["title_bg"])
        section_fill = PatternFill("solid", start_color=self.COLORS["section_header_bg"])
        subsection_fill = PatternFill("solid", start_color=self.COLORS["subsection_bg"])
        label_fill = PatternFill("solid", start_color=self.COLORS["stat_label_bg"])
        teal_fill = PatternFill("solid", start_color=self.COLORS["teal_bg"])
        success_fill = PatternFill("solid", start_color=self.COLORS["success_bg"])

        white_font = Font(bold=True, color="FFFFFF", size=14)
        section_font = Font(bold=True, color="FFFFFF", size=11)
        label_font = Font(bold=True, color="1F4E79", size=10)
        value_font = Font(bold=True, color="000000", size=10)

        # Set column widths
        ws.column_dimensions["A"].width = 28
        ws.column_dimensions["B"].width = 75

        row = 1

        # ===== MAIN TITLE =====
        ws.merge_cells(f"A{row}:B{row}")
        cell = ws[f"A{row}"]
        cell.value = "PHI AUDIT SUMMARY"
        cell.font = Font(bold=True, color="FFFFFF", size=18)
        cell.fill = title_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = thick_border
        ws[f"B{row}"].border = thick_border
        ws.row_dimensions[row].height = 30
        row += 1

        # Subtitle
        ws.merge_cells(f"A{row}:B{row}")
        cell = ws[f"A{row}"]
        cell.value = f"{self.org_name} - HIPAA Shield Encryption Field Audit"
        cell.font = Font(italic=True, color="BDD7EE", size=11)
        cell.fill = title_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = thin_border
        ws[f"B{row}"].border = thin_border
        row += 1

        # Generated date
        ws.merge_cells(f"A{row}:B{row}")
        cell = ws[f"A{row}"]
        cell.value = f"Generated: {datetime.now().strftime('%Y-%m-%d')}"
        cell.font = Font(color="FFFFFF", size=9)
        cell.fill = title_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = thin_border
        ws[f"B{row}"].border = thin_border
        row += 2

        # ===== AUDIT STATISTICS SECTION =====
        ws.merge_cells(f"A{row}:B{row}")
        cell = ws[f"A{row}"]
        cell.value = "AUDIT STATISTICS"
        cell.font = section_font
        cell.fill = section_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = thin_border
        ws[f"B{row}"].border = thin_border
        row += 1

        # Statistics rows
        stats = [
            ("Total Objects Analyzed", len(objects)),
            ("Total Fields Reviewed", total_fields),
            ("High Risk Fields", total_high),
            ("Medium Risk Fields", total_medium),
            ("Low Risk Fields", total_low),
            ("Confirmed PHI Fields", total_confirmed_phi),
            ("Fields Sampled", total_sampled if samples else "N/A"),
        ]

        for label, value in stats:
            ws[f"A{row}"].value = label
            ws[f"A{row}"].font = label_font
            ws[f"A{row}"].fill = label_fill
            ws[f"A{row}"].border = thin_border
            ws[f"A{row}"].alignment = Alignment(vertical="center")

            ws[f"B{row}"].value = value
            ws[f"B{row}"].font = value_font
            ws[f"B{row}"].border = thin_border
            ws[f"B{row}"].alignment = Alignment(horizontal="right", vertical="center")

            # Color code risk values
            if "High" in label:
                ws[f"B{row}"].fill = PatternFill("solid", start_color=self.COLORS["danger_bg"])
            elif "Medium" in label:
                ws[f"B{row}"].fill = PatternFill("solid", start_color=self.COLORS["warning_bg"])
            elif "Low" in label:
                ws[f"B{row}"].fill = PatternFill("solid", start_color="FFFFD0")
            else:
                ws[f"B{row}"].fill = success_fill

            row += 1

        row += 1

        # ===== DATA SAMPLING METHODOLOGY =====
        ws.merge_cells(f"A{row}:B{row}")
        cell = ws[f"A{row}"]
        cell.value = "DATA SAMPLING METHODOLOGY"
        cell.font = section_font
        cell.fill = section_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = thin_border
        ws[f"B{row}"].border = thin_border
        row += 1

        # Methodology description
        ws.merge_cells(f"A{row}:B{row}")
        cell = ws[f"A{row}"]
        cell.value = ("Live data sampling was performed via Salesforce REST API to validate PHI risk assessments. "
                     "For each field, actual record data was queried to confirm whether sensitive information is present. "
                     "This approach ensures assessments reflect real-world data usage rather than relying solely on field metadata.")
        cell.font = Font(size=9, color="333333")
        cell.alignment = Alignment(wrap_text=True, vertical="top")
        cell.border = thin_border
        ws[f"B{row}"].border = thin_border
        ws.row_dimensions[row].height = 45
        row += 1

        # Sampling Priority subsection
        ws[f"A{row}"].value = "Sampling Priority:"
        ws[f"A{row}"].font = Font(bold=True, size=9)
        ws[f"A{row}"].border = thin_border
        ws[f"B{row}"].border = thin_border
        row += 1

        sampling_priorities = [
            ("1. High Risk Fields", "All fields flagged as high risk were sampled to confirm PHI presence"),
            ("2. Medium Risk Fields", "Fields with potential PHI indicators were sampled for validation"),
            ("3. First 30 Fields", "Initial fields of each object sampled for baseline coverage"),
        ]

        for priority, desc in sampling_priorities:
            ws[f"A{row}"].value = priority
            ws[f"A{row}"].font = Font(italic=True, color="C00000", size=9)
            ws[f"A{row}"].border = thin_border
            ws[f"B{row}"].value = desc
            ws[f"B{row}"].font = Font(size=9)
            ws[f"B{row}"].border = thin_border
            row += 1

        row += 1

        # ===== RISK LEVEL DEFINITIONS =====
        ws.merge_cells(f"A{row}:B{row}")
        cell = ws[f"A{row}"]
        cell.value = "RISK LEVEL DEFINITIONS"
        cell.font = section_font
        cell.fill = teal_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = thin_border
        ws[f"B{row}"].border = thin_border
        row += 1

        risk_definitions = [
            ("HIGH RISK", self.COLORS["high_risk"],
             "Fields containing direct identifiers or sensitive health information. Includes names, SSN, DOB, addresses, "
             "phone numbers, email, medical records, health conditions, diagnoses, and treatments. These fields REQUIRE "
             "Shield Platform Encryption for HIPAA compliance."),
            ("MEDIUM RISK", self.COLORS["medium_risk"],
             "Fields containing indirect identifiers or potentially sensitive information. Includes dates, geographic data, "
             "demographics, financial amounts, and relationship data that could identify individuals when combined. "
             "Encryption recommended based on data sensitivity."),
            ("LOW RISK", self.COLORS["low_risk"],
             "Fields containing general operational data with minimal privacy implications. Includes status fields, counts, "
             "categories, and flags. Encryption typically not required but should be evaluated in context of overall data "
             "protection strategy."),
            ("NONE", self.COLORS["no_risk"],
             "System fields, IDs, timestamps, and technical metadata with no PHI implications. Includes Salesforce system "
             "fields, lookup relationships, and auto-generated identifiers. No encryption required for HIPAA compliance."),
        ]

        for risk_name, color, definition in risk_definitions:
            ws[f"A{row}"].value = risk_name
            ws[f"A{row}"].font = Font(bold=True, color="FFFFFF" if risk_name in ["HIGH RISK", "MEDIUM RISK"] else "000000", size=10)
            ws[f"A{row}"].fill = PatternFill("solid", start_color=color)
            ws[f"A{row}"].border = thin_border
            ws[f"A{row}"].alignment = Alignment(vertical="top")

            ws[f"B{row}"].value = definition
            ws[f"B{row}"].font = Font(size=9)
            ws[f"B{row}"].alignment = Alignment(wrap_text=True, vertical="top")
            ws[f"B{row}"].border = thin_border
            ws.row_dimensions[row].height = 50
            row += 1

        row += 1

        # ===== ENCRYPTION RECOMMENDATIONS =====
        ws.merge_cells(f"A{row}:B{row}")
        cell = ws[f"A{row}"]
        cell.value = "ENCRYPTION RECOMMENDATIONS"
        cell.font = section_font
        cell.fill = teal_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = thin_border
        ws[f"B{row}"].border = thin_border
        row += 1

        enc_recommendations = [
            ("Deterministic", "Use for fields requiring filter/search capability (e.g., SSN lookup, email search). "
             "Same plaintext always produces same ciphertext, enabling SOQL queries on encrypted data."),
            ("Probabilistic", "Use for maximum security when search/filter not needed (e.g., notes, descriptions, "
             "medical details). Same plaintext produces different ciphertext each time for stronger protection."),
        ]

        for enc_type, description in enc_recommendations:
            ws[f"A{row}"].value = enc_type
            ws[f"A{row}"].font = Font(bold=True, size=10)
            ws[f"A{row}"].fill = subsection_fill
            ws[f"A{row}"].border = thin_border
            ws[f"A{row}"].alignment = Alignment(vertical="top")

            ws[f"B{row}"].value = description
            ws[f"B{row}"].font = Font(size=9)
            ws[f"B{row}"].alignment = Alignment(wrap_text=True, vertical="top")
            ws[f"B{row}"].border = thin_border
            ws.row_dimensions[row].height = 40
            row += 1

        row += 1

        # ===== ENCRYPTION GAP ANALYSIS (if available) =====
        if gap_analysis:
            ws.merge_cells(f"A{row}:B{row}")
            cell = ws[f"A{row}"]
            cell.value = "ENCRYPTION GAP ANALYSIS"
            cell.font = section_font
            cell.fill = PatternFill("solid", start_color="C00000")  # Red for gaps
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = thin_border
            ws[f"B{row}"].border = thin_border
            row += 1

            gap_stats = [
                ("Total PHI Fields Requiring Encryption", gap_analysis.total_phi_fields),
                ("Currently Encrypted", gap_analysis.encrypted_phi_fields),
                ("UNENCRYPTED (GAPS)", gap_analysis.unencrypted_phi_fields),
                ("Encryption Coverage", f"{gap_analysis.coverage_percentage}%"),
                ("Critical Gaps (High Risk)", gap_analysis.high_risk_gaps),
                ("Warning Gaps (Medium Risk)", gap_analysis.medium_risk_gaps),
            ]

            for label, value in gap_stats:
                ws[f"A{row}"].value = label
                ws[f"A{row}"].font = label_font
                ws[f"A{row}"].fill = label_fill
                ws[f"A{row}"].border = thin_border

                ws[f"B{row}"].value = value
                ws[f"B{row}"].font = value_font
                ws[f"B{row}"].border = thin_border
                ws[f"B{row}"].alignment = Alignment(horizontal="right")

                # Color code gap values
                if "UNENCRYPTED" in label or "Critical" in label:
                    ws[f"B{row}"].fill = PatternFill("solid", start_color=self.COLORS["danger_bg"])
                    ws[f"B{row}"].font = Font(bold=True, color="C00000", size=10)
                elif "Warning" in label:
                    ws[f"B{row}"].fill = PatternFill("solid", start_color=self.COLORS["warning_bg"])
                elif "Coverage" in label:
                    coverage = float(str(value).replace("%", ""))
                    if coverage >= 80:
                        ws[f"B{row}"].fill = success_fill
                    elif coverage >= 50:
                        ws[f"B{row}"].fill = PatternFill("solid", start_color=self.COLORS["warning_bg"])
                    else:
                        ws[f"B{row}"].fill = PatternFill("solid", start_color=self.COLORS["danger_bg"])

                row += 1

            row += 1

        # ===== STATUS FOOTER =====
        ws.merge_cells(f"A{row}:B{row}")
        cell = ws[f"A{row}"]
        cell.value = "STATUS: AUDIT COMPLETE"
        cell.font = Font(bold=True, color="FFFFFF", size=12)
        cell.fill = PatternFill("solid", start_color="006400")  # Dark green
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = thick_border
        ws[f"B{row}"].border = thick_border
        ws.row_dimensions[row].height = 25

    def _create_encryption_gaps_sheet(
        self,
        wb: Workbook,
        objects: List[ObjectInfo],
        encryption_status: Dict[str, List[Any]],
        gap_analysis: Any
    ):
        """Create professionally styled encryption gaps sheet."""
        ws = wb.create_sheet("Encryption Gaps", 1)

        # Define styles
        thin_border = Border(
            left=Side(style='thin', color='B0B0B0'),
            right=Side(style='thin', color='B0B0B0'),
            top=Side(style='thin', color='B0B0B0'),
            bottom=Side(style='thin', color='B0B0B0')
        )
        header_border = Border(
            left=Side(style='thin', color='8B0000'),
            right=Side(style='thin', color='8B0000'),
            top=Side(style='medium', color='8B0000'),
            bottom=Side(style='medium', color='8B0000')
        )

        danger_fill = PatternFill("solid", start_color="C00000")
        header_fill = PatternFill("solid", start_color="8B0000")
        alt_row_fill = PatternFill("solid", start_color="FFF0F0")  # Light red alternating

        row = 1

        # Collect all gaps first to get count
        all_gaps = []
        for obj in objects:
            obj_statuses = encryption_status.get(obj.api_name, [])
            for status in obj_statuses:
                if status.is_gap:
                    all_gaps.append((obj.api_name, status))

        # Sort by risk tier (High first)
        tier_order = {"High": 0, "Medium": 1, "Low": 2, "None": 3}
        all_gaps.sort(key=lambda x: tier_order.get(x[1].phi_risk_tier, 4))

        # ===== TITLE BANNER =====
        total_cols = 9
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=total_cols)
        title_cell = ws.cell(row=row, column=1)
        title_cell.value = "ENCRYPTION GAPS - ACTION REQUIRED"
        title_cell.font = Font(bold=True, color="FFFFFF", size=14)
        title_cell.fill = danger_fill
        title_cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[row].height = 28
        row += 1

        # Stats row
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=total_cols)
        stats_cell = ws.cell(row=row, column=1)
        high_gaps = sum(1 for _, s in all_gaps if s.phi_risk_tier == "High")
        medium_gaps = sum(1 for _, s in all_gaps if s.phi_risk_tier == "Medium")
        stats_cell.value = f"Total Gaps: {len(all_gaps)}  |  Critical (High Risk): {high_gaps}  |  Warning (Medium Risk): {medium_gaps}  |  Coverage: {gap_analysis.coverage_percentage}%"
        stats_cell.font = Font(color="FFCCCC", size=10)
        stats_cell.fill = danger_fill
        stats_cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[row].height = 20
        row += 1

        # Empty row
        row += 1

        # ===== COLUMN HEADERS =====
        headers = [
            ("Object", 20),
            ("Field Name", 25),
            ("Field Label", 28),
            ("Type", 12),
            ("Risk Tier", 12),
            ("Encrypted", 12),
            ("Enc. Type", 12),
            ("Status", 22),
            ("Recommendation", 35)
        ]

        header_row = row
        for col_idx, (header_text, width) in enumerate(headers, 1):
            cell = ws.cell(row=row, column=col_idx)
            cell.value = header_text
            cell.font = Font(bold=True, color="FFFFFF", size=10)
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = header_border
            ws.column_dimensions[get_column_letter(col_idx)].width = width

        ws.row_dimensions[row].height = 22
        row += 1

        # ===== DATA ROWS =====
        for idx, (obj_name, status) in enumerate(all_gaps):
            # Alternating row colors
            if idx % 2 == 1:
                row_fill = alt_row_fill
            else:
                row_fill = PatternFill("solid", start_color="FFFFFF")

            tier = status.phi_risk_tier

            # Object
            cell = ws.cell(row=row, column=1)
            cell.value = obj_name
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(vertical="center")

            # Field Name
            cell = ws.cell(row=row, column=2)
            cell.value = status.field.api_name
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(vertical="center")

            # Field Label
            cell = ws.cell(row=row, column=3)
            cell.value = status.field.label
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(vertical="center")

            # Field Type
            cell = ws.cell(row=row, column=4)
            cell.value = status.field.field_type
            cell.font = Font(size=9, color="666666")
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(horizontal="center", vertical="center")

            # Risk Tier (color coded)
            cell = ws.cell(row=row, column=5)
            cell.value = tier
            if tier == "High":
                cell.fill = PatternFill("solid", start_color=self.COLORS["gap_critical"])
                cell.font = Font(bold=True, color="FFFFFF", size=9)
            elif tier == "Medium":
                cell.fill = PatternFill("solid", start_color=self.COLORS["gap_warning"])
                cell.font = Font(bold=True, color="000000", size=9)
            else:
                cell.fill = row_fill
                cell.font = Font(size=9)
            cell.border = thin_border
            cell.alignment = Alignment(horizontal="center", vertical="center")

            # Encrypted
            cell = ws.cell(row=row, column=6)
            cell.value = "No"
            cell.font = Font(size=9, color="8B0000", bold=True)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(horizontal="center", vertical="center")

            # Encryption Type
            cell = ws.cell(row=row, column=7)
            cell.value = status.encryption_type
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(horizontal="center", vertical="center")

            # Status
            cell = ws.cell(row=row, column=8)
            cell.value = "GAP - REQUIRES ENCRYPTION"
            if tier == "High":
                cell.fill = PatternFill("solid", start_color=self.COLORS["gap_critical"])
                cell.font = Font(bold=True, color="FFFFFF", size=9)
            elif tier == "Medium":
                cell.fill = PatternFill("solid", start_color=self.COLORS["gap_warning"])
                cell.font = Font(bold=True, color="000000", size=9)
            else:
                cell.fill = row_fill
                cell.font = Font(size=9)
            cell.border = thin_border
            cell.alignment = Alignment(horizontal="center", vertical="center")

            # Recommendation
            cell = ws.cell(row=row, column=9)
            cell.value = status.recommendation
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(wrap_text=True, vertical="center")

            row += 1

        # Freeze header rows
        ws.freeze_panes = f"A{header_row + 1}"

        # Enable filters
        if all_gaps:
            filter_range = f"A{header_row}:{get_column_letter(len(headers))}{row - 1}"
            ws.auto_filter.ref = filter_range

    def _create_object_sheet(
        self,
        wb: Workbook,
        obj: ObjectInfo,
        assessments: List[PHIAssessment],
        samples: Optional[List[SampleResult]],
        encryption_status: Optional[List[Any]] = None
    ):
        """Create professionally styled sheet for a single object."""
        # Truncate sheet name to 31 chars (Excel limit)
        sheet_name = obj.api_name[:31]
        ws = wb.create_sheet(sheet_name)

        # Define styles
        thin_border = Border(
            left=Side(style='thin', color='B0B0B0'),
            right=Side(style='thin', color='B0B0B0'),
            top=Side(style='thin', color='B0B0B0'),
            bottom=Side(style='thin', color='B0B0B0')
        )
        header_border = Border(
            left=Side(style='thin', color='1F4E79'),
            right=Side(style='thin', color='1F4E79'),
            top=Side(style='medium', color='1F4E79'),
            bottom=Side(style='medium', color='1F4E79')
        )

        title_fill = PatternFill("solid", start_color=self.COLORS["title_bg"])
        header_fill = PatternFill("solid", start_color=self.COLORS["section_header_bg"])
        alt_row_fill = PatternFill("solid", start_color="F5F9FD")  # Light blue alternating rows

        # Row counter
        row = 1

        # ===== OBJECT TITLE BANNER =====
        # Count stats for this object
        high_count = sum(1 for a in assessments if a.risk_tier == "High")
        medium_count = sum(1 for a in assessments if a.risk_tier == "Medium")
        low_count = sum(1 for a in assessments if a.risk_tier == "Low")
        gap_count = 0
        if encryption_status:
            for enc in encryption_status:
                if enc.is_gap:
                    gap_count += 1

        # Merge cells for title (span all columns we'll use)
        total_cols = 7  # Base columns
        if encryption_status:
            total_cols += 3
        if samples:
            total_cols += 5

        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=total_cols)
        title_cell = ws.cell(row=row, column=1)
        title_cell.value = f"{obj.label} ({obj.api_name})"
        title_cell.font = Font(bold=True, color="FFFFFF", size=14)
        title_cell.fill = title_fill
        title_cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[row].height = 28
        row += 1

        # Stats row
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=total_cols)
        stats_cell = ws.cell(row=row, column=1)
        stats_text = f"{len(obj.fields)} Fields  |  High Risk: {high_count}  |  Medium Risk: {medium_count}  |  Low Risk: {low_count}"
        if encryption_status:
            stats_text += f"  |  Encryption Gaps: {gap_count}"
        stats_cell.value = stats_text
        stats_cell.font = Font(color="BDD7EE", size=10)
        stats_cell.fill = title_fill
        stats_cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[row].height = 20
        row += 1

        # Empty row for spacing
        row += 1

        # ===== COLUMN HEADERS =====
        headers = [
            ("Field Name", 25),
            ("Field Label", 30),
            ("Type", 12),
            ("Risk", 10),
            ("PHI Assessment", 18),
            ("Enc. Rec.", 14),
            ("Notes", 35)
        ]

        if encryption_status:
            headers.extend([
                ("Encrypted?", 12),
                ("Enc. Type", 14),
                ("Gap?", 12)
            ])

        if samples:
            headers.extend([
                ("Sampled", 10),
                ("Has Data", 10),
                ("Records", 10),
                ("Sample (Masked)", 30),
                ("Error", 20)
            ])

        # Write headers
        header_row = row
        for col_idx, (header_text, width) in enumerate(headers, 1):
            cell = ws.cell(row=row, column=col_idx)
            cell.value = header_text
            cell.font = Font(bold=True, color="FFFFFF", size=10)
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = header_border
            ws.column_dimensions[get_column_letter(col_idx)].width = width

        ws.row_dimensions[row].height = 22
        row += 1

        # Build sample lookup
        sample_lookup = {}
        if samples:
            for s in samples:
                sample_lookup[s.field.api_name] = s

        # Build encryption lookup
        enc_lookup = {}
        if encryption_status:
            for enc in encryption_status:
                enc_lookup[enc.field.api_name] = enc

        # Sort assessments by risk tier
        tier_order = {"High": 0, "Medium": 1, "Low": 2, "None": 3}
        sorted_assessments = sorted(
            assessments,
            key=lambda a: (tier_order.get(a.risk_tier, 4), a.field.api_name)
        )

        # Risk tier colors and styles
        tier_fills = {
            "High": PatternFill("solid", start_color=self.COLORS["high_risk"]),
            "Medium": PatternFill("solid", start_color=self.COLORS["medium_risk"]),
            "Low": PatternFill("solid", start_color=self.COLORS["low_risk"]),
            "None": PatternFill("solid", start_color=self.COLORS["no_risk"])
        }
        tier_fonts = {
            "High": Font(bold=True, color="8B0000", size=9),
            "Medium": Font(bold=True, color="8B4513", size=9),
            "Low": Font(color="666600", size=9),
            "None": Font(color="006400", size=9)
        }

        # Add data rows
        data_start_row = row
        for idx, assessment in enumerate(sorted_assessments):
            # Alternating row colors for readability
            if idx % 2 == 1:
                row_fill = alt_row_fill
            else:
                row_fill = PatternFill("solid", start_color="FFFFFF")

            col = 1

            # Field Name
            cell = ws.cell(row=row, column=col)
            cell.value = assessment.field.api_name
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(vertical="center")
            col += 1

            # Field Label
            cell = ws.cell(row=row, column=col)
            cell.value = assessment.field.label
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(vertical="center")
            col += 1

            # Field Type
            cell = ws.cell(row=row, column=col)
            cell.value = assessment.field.field_type
            cell.font = Font(size=9, color="666666")
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(horizontal="center", vertical="center")
            col += 1

            # Risk Tier (color coded)
            cell = ws.cell(row=row, column=col)
            cell.value = assessment.risk_tier
            tier = assessment.risk_tier
            cell.fill = tier_fills.get(tier, row_fill)
            cell.font = tier_fonts.get(tier, Font(size=9))
            cell.border = thin_border
            cell.alignment = Alignment(horizontal="center", vertical="center")
            col += 1

            # PHI Assessment
            cell = ws.cell(row=row, column=col)
            cell.value = assessment.phi_assessment
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(vertical="center")
            col += 1

            # Encryption Recommendation
            cell = ws.cell(row=row, column=col)
            cell.value = assessment.encryption_recommendation
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(horizontal="center", vertical="center")
            col += 1

            # Encryption Notes
            cell = ws.cell(row=row, column=col)
            cell.value = assessment.encryption_notes
            cell.font = Font(size=9)
            cell.fill = row_fill
            cell.border = thin_border
            cell.alignment = Alignment(wrap_text=True, vertical="center")
            col += 1

            # Encryption status columns
            if encryption_status:
                enc = enc_lookup.get(assessment.field.api_name)

                # Is Encrypted
                cell = ws.cell(row=row, column=col)
                is_encrypted = enc.is_encrypted if enc else False
                cell.value = "Yes" if is_encrypted else "No"
                cell.font = Font(size=9, bold=is_encrypted, color="006400" if is_encrypted else "8B0000")
                cell.fill = PatternFill("solid", start_color="C6EFCE") if is_encrypted else row_fill
                cell.border = thin_border
                cell.alignment = Alignment(horizontal="center", vertical="center")
                col += 1

                # Encryption Type
                cell = ws.cell(row=row, column=col)
                cell.value = enc.encryption_type if enc else "None"
                cell.font = Font(size=9)
                cell.fill = row_fill
                cell.border = thin_border
                cell.alignment = Alignment(horizontal="center", vertical="center")
                col += 1

                # Is Gap
                cell = ws.cell(row=row, column=col)
                is_gap = enc.is_gap if enc else False
                cell.value = "YES" if is_gap else "No"
                if is_gap:
                    cell.fill = PatternFill("solid", start_color=self.COLORS["gap_critical"])
                    cell.font = Font(bold=True, color="FFFFFF", size=9)
                else:
                    cell.fill = row_fill
                    cell.font = Font(size=9, color="006400")
                cell.border = thin_border
                cell.alignment = Alignment(horizontal="center", vertical="center")
                col += 1

            # Sample columns
            if samples:
                sample = sample_lookup.get(assessment.field.api_name)

                # Sampled
                cell = ws.cell(row=row, column=col)
                sampled = sample.sampled if sample else False
                cell.value = "Yes" if sampled else "No"
                cell.font = Font(size=9)
                cell.fill = row_fill
                cell.border = thin_border
                cell.alignment = Alignment(horizontal="center", vertical="center")
                col += 1

                # Has Data
                cell = ws.cell(row=row, column=col)
                has_data = sample.has_data if sample else "N/A"
                cell.value = has_data
                if has_data == "Yes":
                    cell.font = Font(size=9, color="006400", bold=True)
                else:
                    cell.font = Font(size=9, color="666666")
                cell.fill = row_fill
                cell.border = thin_border
                cell.alignment = Alignment(horizontal="center", vertical="center")
                col += 1

                # Record Count
                cell = ws.cell(row=row, column=col)
                cell.value = sample.record_count if sample else 0
                cell.font = Font(size=9)
                cell.fill = row_fill
                cell.border = thin_border
                cell.alignment = Alignment(horizontal="center", vertical="center")
                col += 1

                # Sample Value
                cell = ws.cell(row=row, column=col)
                cell.value = sample.sample_value if sample else ""
                cell.font = Font(size=9, color="666666", italic=True)
                cell.fill = row_fill
                cell.border = thin_border
                cell.alignment = Alignment(vertical="center")
                col += 1

                # Error
                cell = ws.cell(row=row, column=col)
                cell.value = sample.error_message if sample else ""
                if sample and sample.error_message:
                    cell.font = Font(size=9, color="8B0000")
                else:
                    cell.font = Font(size=9)
                cell.fill = row_fill
                cell.border = thin_border
                cell.alignment = Alignment(vertical="center")
                col += 1

            row += 1

        # Freeze header rows (title + stats + blank + header)
        ws.freeze_panes = f"A{header_row + 1}"

        # Enable filters on the data header row
        if sorted_assessments:
            filter_range = f"A{header_row}:{get_column_letter(len(headers))}{row - 1}"
            ws.auto_filter.ref = filter_range

    def _generate_csv(
        self,
        objects: List[ObjectInfo],
        assessments: Dict[str, List[PHIAssessment]],
        samples: Optional[Dict[str, List[SampleResult]]],
        output_path: str,
        encryption_status: Optional[Dict[str, List[Any]]] = None,
        gap_analysis: Optional[Any] = None
    ) -> str:
        """Generate CSV report (single flat file)."""
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)

            # Headers
            headers = [
                "Object",
                "Field Name",
                "Field Label",
                "Field Type",
                "Risk Tier",
                "PHI Assessment",
                "Encryption Rec",
                "Encryption Notes"
            ]

            if encryption_status:
                headers.extend([
                    "Is Encrypted",
                    "Encryption Type",
                    "Is Gap"
                ])

            if samples:
                headers.extend([
                    "Data Sampled",
                    "Has Data",
                    "Record Count",
                    "Sample Value",
                    "Error"
                ])

            writer.writerow(headers)

            # Data rows
            for obj in objects:
                obj_assessments = assessments.get(obj.api_name, [])
                obj_samples = samples.get(obj.api_name) if samples else None
                obj_encryption = encryption_status.get(obj.api_name) if encryption_status else None

                sample_lookup = {}
                if obj_samples:
                    for s in obj_samples:
                        sample_lookup[s.field.api_name] = s

                enc_lookup = {}
                if obj_encryption:
                    for enc in obj_encryption:
                        enc_lookup[enc.field.api_name] = enc

                for assessment in obj_assessments:
                    row = [
                        obj.api_name,
                        assessment.field.api_name,
                        assessment.field.label,
                        assessment.field.field_type,
                        assessment.risk_tier,
                        assessment.phi_assessment,
                        assessment.encryption_recommendation,
                        assessment.encryption_notes
                    ]

                    if encryption_status:
                        enc = enc_lookup.get(assessment.field.api_name)
                        if enc:
                            row.extend([
                                "Yes" if enc.is_encrypted else "No",
                                enc.encryption_type,
                                "Yes" if enc.is_gap else "No"
                            ])
                        else:
                            row.extend(["Unknown", "Unknown", "Unknown"])

                    if samples:
                        sample = sample_lookup.get(assessment.field.api_name)
                        if sample:
                            row.extend([
                                "Yes" if sample.sampled else "No",
                                sample.has_data,
                                sample.record_count,
                                sample.sample_value,
                                sample.error_message or ""
                            ])
                        else:
                            row.extend(["No", "N/A", 0, "", ""])

                    writer.writerow(row)

        return output_path

    def _generate_json(
        self,
        objects: List[ObjectInfo],
        assessments: Dict[str, List[PHIAssessment]],
        samples: Optional[Dict[str, List[SampleResult]]],
        output_path: str,
        encryption_status: Optional[Dict[str, List[Any]]] = None,
        gap_analysis: Optional[Any] = None
    ) -> str:
        """Generate JSON report."""
        report = {
            "metadata": {
                "organization": self.org_name,
                "generated": datetime.now().isoformat(),
                "total_objects": len(objects),
                "total_fields": sum(len(obj.fields) for obj in objects)
            },
            "summary": {
                "high_risk": sum(
                    1 for obj_a in assessments.values()
                    for a in obj_a if a.risk_tier == "High"
                ),
                "medium_risk": sum(
                    1 for obj_a in assessments.values()
                    for a in obj_a if a.risk_tier == "Medium"
                ),
                "low_risk": sum(
                    1 for obj_a in assessments.values()
                    for a in obj_a if a.risk_tier == "Low"
                )
            },
            "objects": {}
        }

        # Add encryption gap analysis if available
        if gap_analysis:
            report["encryption_gap_analysis"] = {
                "total_phi_fields": gap_analysis.total_phi_fields,
                "encrypted_phi_fields": gap_analysis.encrypted_phi_fields,
                "unencrypted_phi_fields": gap_analysis.unencrypted_phi_fields,
                "coverage_percentage": gap_analysis.coverage_percentage,
                "high_risk_gaps": gap_analysis.high_risk_gaps,
                "medium_risk_gaps": gap_analysis.medium_risk_gaps,
                "gaps_by_object": gap_analysis.gaps_by_object
            }

        for obj in objects:
            obj_assessments = assessments.get(obj.api_name, [])
            obj_samples = samples.get(obj.api_name) if samples else None
            obj_encryption = encryption_status.get(obj.api_name) if encryption_status else None

            sample_lookup = {}
            if obj_samples:
                for s in obj_samples:
                    sample_lookup[s.field.api_name] = s

            enc_lookup = {}
            if obj_encryption:
                for enc in obj_encryption:
                    enc_lookup[enc.field.api_name] = enc

            fields_data = []
            for assessment in obj_assessments:
                field_data = {
                    "field_name": assessment.field.api_name,
                    "field_label": assessment.field.label,
                    "field_type": assessment.field.field_type,
                    "risk_tier": assessment.risk_tier,
                    "phi_assessment": assessment.phi_assessment,
                    "encryption_recommendation": assessment.encryption_recommendation,
                    "encryption_notes": assessment.encryption_notes
                }

                if encryption_status:
                    enc = enc_lookup.get(assessment.field.api_name)
                    if enc:
                        field_data["encryption"] = {
                            "is_encrypted": enc.is_encrypted,
                            "encryption_type": enc.encryption_type,
                            "is_gap": enc.is_gap,
                            "recommendation": enc.recommendation
                        }

                if samples:
                    sample = sample_lookup.get(assessment.field.api_name)
                    if sample:
                        field_data["sampling"] = {
                            "sampled": sample.sampled,
                            "has_data": sample.has_data,
                            "record_count": sample.record_count,
                            "sample_value": sample.sample_value,
                            "error": sample.error_message
                        }

                fields_data.append(field_data)

            report["objects"][obj.api_name] = {
                "label": obj.label,
                "is_custom": obj.is_custom,
                "field_count": len(obj.fields),
                "fields": fields_data
            }

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        return output_path
