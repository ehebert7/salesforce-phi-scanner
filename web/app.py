"""
FastAPI application for PHI Scanner Web UI.
"""

import asyncio
import json
import queue
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from contextlib import asynccontextmanager
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, BackgroundTasks, Request
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

# Import scanner modules
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner.connection import SalesforceConnection, list_authenticated_orgs
from scanner.metadata import MetadataScanner, ObjectInfo
from scanner.categorizer import PHICategorizer, PHIAssessment
from scanner.sampler import DataSampler, SampleResult
from scanner.reporter import ReportGenerator
from scanner.encryption import EncryptionChecker, EncryptionGapAnalysis

from .models import (
    Database, ScanRequest, ScanStatus, ScanSummary, ScanProgress,
    OrgInfo, ObjectSummary, ObjectResult, FieldResult, RiskTier,
    ScanDetailResponse, EncryptionGapSummary, OutputFormat
)


# Active WebSocket connections for progress updates
active_connections: Dict[str, List[WebSocket]] = {}

# Running scans
running_scans: Dict[str, asyncio.Task] = {}

# Database instance
db = Database()

# Thread pool for running blocking scanner operations
executor = ThreadPoolExecutor(max_workers=4)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler."""
    # Startup
    yield
    # Shutdown - cancel any running scans
    for scan_id, task in running_scans.items():
        task.cancel()


app = FastAPI(
    title="PHI Scanner",
    description="Web UI for scanning Salesforce orgs for PHI fields",
    version="1.0.0",
    lifespan=lifespan
)

# Mount static files and templates
static_path = Path(__file__).parent / "static"
templates_path = Path(__file__).parent / "templates"

if static_path.exists():
    app.mount("/static", StaticFiles(directory=str(static_path)), name="static")

templates = Jinja2Templates(directory=str(templates_path))


# WebSocket connection manager
async def broadcast_progress(scan_id: str, progress: ScanProgress):
    """Broadcast progress to all connected clients for a scan."""
    if scan_id in active_connections:
        message = progress.model_dump_json()
        disconnected = []
        for ws in active_connections[scan_id]:
            try:
                await ws.send_text(message)
            except:
                disconnected.append(ws)
        # Clean up disconnected
        for ws in disconnected:
            active_connections[scan_id].remove(ws)


# API Routes

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Render home page."""
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/api/orgs", response_model=List[OrgInfo])
async def get_orgs():
    """Get list of authenticated SF CLI orgs."""
    orgs = list_authenticated_orgs()

    return [
        OrgInfo(
            alias=org.get("alias", ""),
            username=org.get("username", ""),
            org_id=org.get("orgId", ""),
            instance_url=org.get("instanceUrl", ""),
            is_default=org.get("isDefaultUsername", False)
        )
        for org in orgs
    ]


@app.get("/api/orgs/{org_alias}/objects", response_model=List[ObjectSummary])
async def get_objects(org_alias: str):
    """Get available objects for an org."""
    try:
        connection = SalesforceConnection(org_alias=org_alias)
        result = connection.get_objects()

        if "error" in result:
            raise HTTPException(status_code=500, detail=result.get("error"))

        objects = []
        for obj in result.get("sobjects", []):
            if obj.get("queryable", False):
                objects.append(ObjectSummary(
                    api_name=obj.get("name", ""),
                    label=obj.get("label", ""),
                    is_custom=obj.get("custom", False)
                ))

        # Sort: custom first, then by name
        objects.sort(key=lambda x: (not x.is_custom, x.api_name))

        return objects

    except ConnectionError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/scans", response_model=ScanSummary)
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new PHI scan."""
    scan_id = str(uuid.uuid4())[:8]

    # Create scan record
    scan = db.create_scan(scan_id, request.org_alias)

    # Start scan in background
    task = asyncio.create_task(
        run_scan_async(scan_id, request)
    )
    running_scans[scan_id] = task

    return scan


@app.get("/api/scans", response_model=List[ScanSummary])
async def list_scans(limit: int = 20):
    """Get list of recent scans."""
    return db.get_recent_scans(limit)


@app.get("/api/scans/{scan_id}", response_model=ScanSummary)
async def get_scan(scan_id: str):
    """Get scan status and summary."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@app.get("/api/scans/{scan_id}/results")
async def get_scan_results(scan_id: str):
    """Get detailed scan results."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    results = db.get_scan_results(scan_id)

    objects = []
    for obj_name, results_json in results.items():
        obj_data = json.loads(results_json)
        objects.append(ObjectResult(**obj_data))

    return ScanDetailResponse(summary=scan, objects=objects)


@app.get("/api/scans/{scan_id}/download")
async def download_report(scan_id: str):
    """Download the generated report file."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    if not scan.output_file or not Path(scan.output_file).exists():
        raise HTTPException(status_code=404, detail="Report file not found")

    return FileResponse(
        scan.output_file,
        filename=Path(scan.output_file).name,
        media_type="application/octet-stream"
    )


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str):
    """Delete a scan and its results."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Cancel if running
    if scan_id in running_scans:
        running_scans[scan_id].cancel()
        del running_scans[scan_id]

    # Delete from database
    db.delete_scan(scan_id)

    return {"message": "Scan deleted"}


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    """Cancel a running scan."""
    if scan_id not in running_scans:
        raise HTTPException(status_code=400, detail="Scan is not running")

    running_scans[scan_id].cancel()
    db.update_scan(scan_id, status=ScanStatus.CANCELLED)

    return {"message": "Scan cancelled"}


@app.websocket("/ws/scans/{scan_id}")
async def websocket_endpoint(websocket: WebSocket, scan_id: str):
    """WebSocket endpoint for scan progress updates."""
    await websocket.accept()

    # Add to active connections
    if scan_id not in active_connections:
        active_connections[scan_id] = []
    active_connections[scan_id].append(websocket)

    try:
        while True:
            # Keep connection alive
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_connections[scan_id].remove(websocket)
        if not active_connections[scan_id]:
            del active_connections[scan_id]


# Synchronous scan function to run in thread pool
def run_scan_sync(scan_id: str, request: ScanRequest, progress_queue: queue.Queue):
    """Run scan synchronously, putting progress updates in a thread-safe queue."""
    def send_progress(phase: str, percent: float, message: str, **kwargs):
        progress = ScanProgress(
            scan_id=scan_id,
            status=ScanStatus.RUNNING,
            current_phase=phase,
            progress_percent=percent,
            message=message,
            **kwargs
        )
        progress_queue.put(progress)  # Thread-safe put

    try:
        # Update status to running
        db.update_scan(scan_id, status=ScanStatus.RUNNING)
        send_progress("connecting", 0, "Connecting to org...")

        # Connect to org
        connection = SalesforceConnection(org_alias=request.org_alias)
        org_name = connection.get_org_display_name()
        db.update_scan(scan_id, org_name=org_name)
        send_progress("metadata", 10, f"Connected to {org_name}. Fetching metadata...")

        # Get objects to scan
        metadata_scanner = MetadataScanner(connection=connection)
        objects = metadata_scanner.get_objects(
            mode="full",
            object_filter=request.objects if request.objects else None
        )

        total_objects = len(objects)
        total_fields = sum(len(obj.fields) for obj in objects)
        db.update_scan(scan_id, total_objects=total_objects, total_fields=total_fields)
        send_progress("categorizing", 20, f"Found {total_objects} objects with {total_fields} fields. Categorizing...", total_objects=total_objects)

        # Categorize fields
        categorizer = PHICategorizer()
        assessments: Dict[str, List[PHIAssessment]] = {}

        for obj in objects:
            obj_assessments = categorizer.categorize_fields(obj.fields)
            assessments[obj.api_name] = obj_assessments

        # Calculate stats
        all_assessments = [a for obj_a in assessments.values() for a in obj_a]
        stats = categorizer.get_summary_stats(all_assessments)

        db.update_scan(
            scan_id,
            high_risk_fields=stats['high'],
            medium_risk_fields=stats['medium'],
            low_risk_fields=stats['low']
        )
        send_progress("sampling", 40, f"Categorized: {stats['high']} high, {stats['medium']} medium risk. Sampling data...")

        # Sample data if requested
        samples: Dict[str, List[SampleResult]] = {}
        if request.sample_data:
            sampler = DataSampler(connection=connection)

            for i, obj in enumerate(objects):
                percent = 40 + (i / max(total_objects, 1) * 30)
                send_progress("sampling", percent, f"Sampling {obj.api_name}...",
                            current_object=obj.api_name, objects_completed=i, total_objects=total_objects)

                obj_samples = sampler.sample_object(obj)
                samples[obj.api_name] = obj_samples

        # Check encryption if requested
        encryption_status = None
        gap_analysis = None
        if request.check_encryption:
            send_progress("encryption", 75, "Checking encryption status...")

            enc_checker = EncryptionChecker(connection)
            encryption_status, gap_analysis = enc_checker.analyze_encryption_gaps(
                objects, assessments
            )
            db.update_scan(scan_id, encryption_gaps=gap_analysis.unencrypted_phi_fields)

        send_progress("reporting", 90, "Generating report...")

        # Generate report
        output_format = request.output_format.value
        reporter = ReportGenerator(org_name=org_name, output_format=output_format)

        output_path = reporter.generate_report(
            objects=objects,
            assessments=assessments,
            samples=samples if samples else None,
            encryption_status=encryption_status,
            gap_analysis=gap_analysis
        )

        # Save results to database
        for obj in objects:
            obj_assessments = assessments.get(obj.api_name, [])
            obj_samples = samples.get(obj.api_name) if samples else None
            obj_encryption = encryption_status.get(obj.api_name) if encryption_status else None

            obj_result = build_object_result(obj, obj_assessments, obj_samples, obj_encryption)
            db.save_scan_results(scan_id, obj.api_name, obj_result.model_dump_json())

        # Update scan as completed
        db.update_scan(
            scan_id,
            status=ScanStatus.COMPLETED,
            completed_at=datetime.now(),
            output_file=output_path
        )

        # Send completion
        progress_queue.put(ScanProgress(
            scan_id=scan_id,
            status=ScanStatus.COMPLETED,
            current_phase="complete",
            progress_percent=100,
            message=f"Scan complete! Report: {output_path}"
        ))

        return output_path

    except Exception as e:
        error_msg = str(e)
        db.update_scan(
            scan_id,
            status=ScanStatus.FAILED,
            completed_at=datetime.now(),
            error_message=error_msg
        )
        progress_queue.put(ScanProgress(
            scan_id=scan_id,
            status=ScanStatus.FAILED,
            current_phase="error",
            progress_percent=0,
            message=f"Error: {error_msg}"
        ))
        raise


# Background scan task
async def run_scan_async(scan_id: str, request: ScanRequest):
    """Run scan in background with progress updates."""
    loop = asyncio.get_event_loop()
    progress_queue = queue.Queue()  # Thread-safe queue

    # Start the sync scan in thread pool
    scan_future = loop.run_in_executor(
        executor,
        run_scan_sync,
        scan_id,
        request,
        progress_queue
    )

    # Process progress updates while scan runs
    try:
        while not scan_future.done():
            # Poll the thread-safe queue without blocking the event loop
            try:
                progress = progress_queue.get_nowait()
                await broadcast_progress(scan_id, progress)

                # If completed or failed, we're done
                if progress.status in [ScanStatus.COMPLETED, ScanStatus.FAILED]:
                    break
            except queue.Empty:
                # No progress update available, yield control and wait a bit
                await asyncio.sleep(0.1)

        # Drain any remaining progress updates
        while True:
            try:
                progress = progress_queue.get_nowait()
                await broadcast_progress(scan_id, progress)
            except queue.Empty:
                break

        # Wait for scan to complete
        await scan_future

    except asyncio.CancelledError:
        db.update_scan(scan_id, status=ScanStatus.CANCELLED)
        await broadcast_progress(scan_id, ScanProgress(
            scan_id=scan_id,
            status=ScanStatus.CANCELLED,
            current_phase="cancelled",
            progress_percent=0,
            message="Scan cancelled"
        ))

    except Exception as e:
        error_msg = str(e)
        db.update_scan(
            scan_id,
            status=ScanStatus.FAILED,
            completed_at=datetime.now(),
            error_message=error_msg
        )

        await broadcast_progress(scan_id, ScanProgress(
            scan_id=scan_id,
            status=ScanStatus.FAILED,
            current_phase="error",
            progress_percent=0,
            message=f"Error: {error_msg}"
        ))

    finally:
        # Clean up
        if scan_id in running_scans:
            del running_scans[scan_id]


def build_object_result(
    obj: ObjectInfo,
    assessments: List[PHIAssessment],
    samples: Optional[List[SampleResult]],
    encryption_statuses: Optional[List] = None
) -> ObjectResult:
    """Build ObjectResult from scan data."""
    # Build lookups
    sample_lookup = {}
    if samples:
        for s in samples:
            sample_lookup[s.field.api_name] = s

    enc_lookup = {}
    if encryption_statuses:
        for enc in encryption_statuses:
            enc_lookup[enc.field.api_name] = enc

    fields = []
    high_count = 0
    medium_count = 0
    low_count = 0
    gap_count = 0

    for assessment in assessments:
        field_name = assessment.field.api_name

        sample = sample_lookup.get(field_name)
        enc = enc_lookup.get(field_name)

        field_result = FieldResult(
            field_name=field_name,
            field_label=assessment.field.label,
            field_type=assessment.field.field_type,
            risk_tier=RiskTier(assessment.risk_tier),
            phi_assessment=assessment.phi_assessment,
            encryption_recommendation=assessment.encryption_recommendation,
            encryption_notes=assessment.encryption_notes,
            is_encrypted=enc.is_encrypted if enc else False,
            encryption_type=enc.encryption_type if enc else "None",
            is_gap=enc.is_gap if enc else False,
            has_data=sample.has_data if sample else "Unknown",
            sample_value=sample.sample_value if sample else ""
        )

        fields.append(field_result)

        if assessment.risk_tier == "High":
            high_count += 1
        elif assessment.risk_tier == "Medium":
            medium_count += 1
        elif assessment.risk_tier == "Low":
            low_count += 1

        if enc and enc.is_gap:
            gap_count += 1

    return ObjectResult(
        api_name=obj.api_name,
        label=obj.label,
        is_custom=obj.is_custom,
        field_count=len(obj.fields),
        high_risk_count=high_count,
        medium_risk_count=medium_count,
        low_risk_count=low_count,
        encryption_gaps=gap_count,
        fields=fields
    )
