import os
from dotenv import load_dotenv
from datetime import datetime, timezone, timedelta
import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database import engine, get_db, SessionLocal
from app import key_history, models, workflow
from app.models import APIKeyRecord
from app.key_schemas import (
    APIKeyCreate,
    APIKeyResponse,
    APIKeyStatusUpdate,
    APIKeyRotationUpdate,
    APIKeyHistoryResponse,
)
from app.workflow_schemas import AlertStatusUpdate, AlertNotesUpdate
from app.schemas import APIEventCreate, APIEventResponse
from app.detection import (
    detect_unusual_ip,
    detect_request_spike,
    detect_repeated_failures,
    detect_dormant_key,
    detect_expired_api_keys,
    detect_keys_nearing_expiry,
    detect_stale_api_keys,
    detect_multiple_ip_addresses,
)
from app.notifications import manager

# ---------------------------------------------------------
# AUTOMATIC API KEY LIFECYCLE MONITORING
# ---------------------------------------------------------


# ---------------------------------------------------------
# AUTOMATIC API KEY LIFECYCLE MONITORING
# ---------------------------------------------------------
load_dotenv()

MONITOR_INTERVAL_SECONDS = int(
    os.getenv("KEYSENTRY_MONITOR_INTERVAL", "60")
)

if MONITOR_INTERVAL_SECONDS < 1:
    raise ValueError("Monitoring interval must be at least 1 second")

logger = logging.getLogger("keysentry")


def run_lifecycle_checks():
    """
    Run API key lifecycle checks using a dedicated database session.
    Return newly generated alerts.
    """
    db = SessionLocal()

    notification_alerts = []

    try:
        expired_alerts = detect_expired_api_keys(db)
        upcoming_alerts = detect_keys_nearing_expiry(db)
        stale_alerts = detect_stale_api_keys(db)

        all_alerts = (
            expired_alerts
            + upcoming_alerts
            + stale_alerts
        )

        for alert in all_alerts:
            notification_alerts.append({
                "alert_id": alert.alert_id,
                "api_key_id": alert.api_key_id,
                "alert_type": alert.alert_type,
                "description": alert.description,
                "source_ip": alert.source_ip,
                "risk_score": alert.risk_score,
                "severity": alert.severity,
                "timestamp": alert.timestamp.isoformat(),
            })

        print(
            "AUTOMATIC MONITORING COMPLETED:",
            len(expired_alerts), "expired alerts,",
            len(upcoming_alerts), "upcoming expiry alerts,",
            len(stale_alerts), "stale rotation alerts"
        )

        return notification_alerts

    except Exception:
        db.rollback()
        logger.exception("Automatic lifecycle monitoring failed")
        return []

    finally:
        db.close()


async def lifecycle_monitor():
    """
    Run lifecycle checks every 60 seconds
    and broadcast new alerts to connected dashboards.
    """
    while True:
        try:
            alerts = await asyncio.to_thread(
                run_lifecycle_checks
            )

            for alert in alerts:
                await manager.broadcast(alert)

        except asyncio.CancelledError:
            raise

        except Exception:
            logger.exception(
                "Error in automatic lifecycle monitoring loop"
            )

        await asyncio.sleep(MONITOR_INTERVAL_SECONDS)
        


# ---------------------------------------------------------
# DATABASE TABLE CREATION
# ---------------------------------------------------------

models.Base.metadata.create_all(bind=engine)
workflow.Base.metadata.create_all(bind=engine)
key_history.Base.metadata.create_all(bind=engine)


# ---------------------------------------------------------
# FASTAPI APPLICATION
# ---------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Start automatic lifecycle monitoring
    monitoring_task = asyncio.create_task(lifecycle_monitor())

    logger.info("KeySentry automatic monitoring started")

    try:
        yield

    finally:
        # Stop monitoring when the server shuts down
        monitoring_task.cancel()

        try:
            await monitoring_task
        except asyncio.CancelledError:
            logger.info("KeySentry automatic monitoring stopped")


app = FastAPI(
    title="KeySentry",
    description="Real-Time API Key and Service Account Threat Detection System",
    version="1.0.0",
    lifespan=lifespan,
)


# ---------------------------------------------------------
# DASHBOARD STATIC FILES
# ---------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
DASHBOARD_DIR = BASE_DIR / "dashboard"

app.mount(
    "/static",
    StaticFiles(directory=DASHBOARD_DIR),
    name="static",
)


@app.get("/dashboard")
def dashboard():
    return FileResponse(DASHBOARD_DIR / "index.html")


# ---------------------------------------------------------
# BASIC ROUTES
# ---------------------------------------------------------

@app.get("/")
def home():
    return {
        "project": "KeySentry",
        "message": "API Security Monitoring System is running!",
        "status": "Online",
        "version": "1.0.0",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/about")
def about():
    return {
        "name": "KeySentry",
        "purpose": "Detect suspicious API key and service account activity",
        "features": [
            "API activity monitoring",
            "Unusual IP detection",
            "Request spike detection",
            "Repeated authentication failure detection",
            "Dormant key detection",
            "Multiple IP address detection",
            "Risk scoring",
            "Security alerts",
            "API key inventory and lifecycle checks",
            "Real-time WebSocket notifications",
        ],
    }


# ---------------------------------------------------------
# API EVENT COLLECTION
# ---------------------------------------------------------

@app.post("/events", response_model=APIEventResponse)
async def collect_event(
    event: APIEventCreate,
    db: Session = Depends(get_db),
):
    new_event = models.APIEvent(
        event_id=str(uuid4()),
        api_key_id=event.api_key_id,
        source_ip=str(event.source_ip),
        endpoint=event.endpoint,
        method=event.method,
        status_code=event.status_code,
        timestamp=event.timestamp,
    )

    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    # Run all event-based detection rules.
    detected_alerts = []

    detection_functions = [
        detect_unusual_ip,
        detect_request_spike,
        detect_repeated_failures,
        detect_dormant_key,
        detect_multiple_ip_addresses,
    ]

    for detection_function in detection_functions:
        alert = detection_function(db, new_event)
        if alert is not None:
            detected_alerts.append(alert)

    # Send detected alerts to connected dashboards.
    for alert in detected_alerts:
        await manager.broadcast({
            "alert_id": alert.alert_id,
            "api_key_id": alert.api_key_id,
            "alert_type": alert.alert_type,
            "description": alert.description,
            "source_ip": alert.source_ip,
            "risk_score": alert.risk_score,
            "severity": alert.severity,
            "timestamp": alert.timestamp.isoformat(),
        })

    return new_event


# ---------------------------------------------------------
# API EVENTS
# ---------------------------------------------------------

@app.get("/events", response_model=list[APIEventResponse])
def get_events(db: Session = Depends(get_db)):
    return (
        db.query(models.APIEvent)
        .order_by(models.APIEvent.id.desc())
        .all()
    )


@app.get("/events/count")
def get_event_count(db: Session = Depends(get_db)):
    total = db.query(models.APIEvent).count()
    return {"total_events": total}


# ---------------------------------------------------------
# SECURITY ALERTS
# ---------------------------------------------------------

@app.get("/alerts")
def get_alerts(db: Session = Depends(get_db)):
    return (
        db.query(models.SecurityAlert)
        .order_by(models.SecurityAlert.id.desc())
        .all()
    )


@app.get("/alerts/count")
def get_alert_count(db: Session = Depends(get_db)):
    total = db.query(models.SecurityAlert).count()
    return {"total_alerts": total}


# ---------------------------------------------------------
# API KEY RISK SCORING
# ---------------------------------------------------------

@app.get("/risk/{api_key_id}")
def calculate_risk_score(
    api_key_id: str,
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    cutoff = now - timedelta(hours=24)

    alerts = (
        db.query(models.SecurityAlert)
        .filter(
            models.SecurityAlert.api_key_id == api_key_id,
            models.SecurityAlert.timestamp >= cutoff,
        )
        .all()
    )

    if not alerts:
        return {
            "api_key_id": api_key_id,
            "risk_score": 0,
            "severity": "LOW",
            "total_alerts": 0,
            "detection_types": [],
            "message": "No recent security alerts found.",
        }

    # Keep the highest score for each detection type.
    unique_detection_scores = {}

    for alert in alerts:
        current_score = unique_detection_scores.get(alert.alert_type, 0)
        unique_detection_scores[alert.alert_type] = max(
            current_score,
            alert.risk_score,
        )

    total_score = min(100, sum(unique_detection_scores.values()))

    if total_score >= 90:
        severity = "CRITICAL"
    elif total_score >= 70:
        severity = "HIGH"
    elif total_score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "api_key_id": api_key_id,
        "risk_score": total_score,
        "severity": severity,
        "total_alerts": len(alerts),
        "detection_types": list(unique_detection_scores.keys()),
        "message": "Risk assessment completed successfully.",
    }


# ---------------------------------------------------------
# ALERTS WITH INVESTIGATION STATUS
# ---------------------------------------------------------

@app.get("/alerts/managed")
def get_managed_alerts(db: Session = Depends(get_db)):
    alerts = (
        db.query(models.SecurityAlert)
        .order_by(models.SecurityAlert.id.desc())
        .all()
    )

    results = []

    for alert in alerts:
        workflow_record = (
            db.query(workflow.AlertWorkflow)
            .filter(
                workflow.AlertWorkflow.alert_id == alert.alert_id
            )
            .first()
        )

        results.append({
            "alert_id": alert.alert_id,
            "api_key_id": alert.api_key_id,
            "alert_type": alert.alert_type,
            "description": alert.description,
            "source_ip": alert.source_ip,
            "risk_score": alert.risk_score,
            "severity": alert.severity,
            "timestamp": alert.timestamp,
            "status": (
                workflow_record.status if workflow_record else "NEW"
            ),
            "investigation_notes": (
                workflow_record.investigation_notes
                if workflow_record else None
            ),
        })

    return results


# ---------------------------------------------------------
# UPDATE ALERT STATUS
# ---------------------------------------------------------

@app.patch("/alerts/{alert_id}/status")
def update_alert_status(
    alert_id: str,
    update: AlertStatusUpdate,
    db: Session = Depends(get_db),
):
    alert = (
        db.query(models.SecurityAlert)
        .filter(models.SecurityAlert.alert_id == alert_id)
        .first()
    )

    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    record = (
        db.query(workflow.AlertWorkflow)
        .filter(workflow.AlertWorkflow.alert_id == alert_id)
        .first()
    )

    if not record:
        record = workflow.AlertWorkflow(
            alert_id=alert_id,
            status=update.status,
        )
        db.add(record)
    else:
        record.status = update.status

    record.updated_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(record)

    return {
        "message": "Alert status updated successfully",
        "alert_id": alert_id,
        "status": record.status,
    }


# ---------------------------------------------------------
# ADD INVESTIGATION NOTES TO AN ALERT
# ---------------------------------------------------------

@app.patch("/alerts/{alert_id}/notes")
def update_alert_notes(
    alert_id: str,
    update: AlertNotesUpdate,
    db: Session = Depends(get_db),
):
    alert = (
        db.query(models.SecurityAlert)
        .filter(models.SecurityAlert.alert_id == alert_id)
        .first()
    )

    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    record = (
        db.query(workflow.AlertWorkflow)
        .filter(workflow.AlertWorkflow.alert_id == alert_id)
        .first()
    )

    if not record:
        record = workflow.AlertWorkflow(
            alert_id=alert_id,
            status="NEW",
            investigation_notes=update.notes,
        )
        db.add(record)
    else:
        record.investigation_notes = update.notes

    record.updated_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(record)

    return {
        "message": "Investigation notes saved successfully",
        "alert_id": alert_id,
        "notes": record.investigation_notes,
    }


# ---------------------------------------------------------
# API KEY HISTORY HELPER
# ---------------------------------------------------------

def record_key_history(
    db: Session,
    api_key_id: str,
    action: str,
    old_status: str = None,
    new_status: str = None,
    details: str = None,
):
    history_record = key_history.APIKeyHistory(
        api_key_id=api_key_id,
        action=action,
        old_status=old_status,
        new_status=new_status,
        details=details,
        changed_by="ADMIN",
        timestamp=datetime.now(timezone.utc),
    )
    db.add(history_record)


# ---------------------------------------------------------
# REGISTER API KEY
# ---------------------------------------------------------

@app.post("/api-keys", response_model=APIKeyResponse)
def register_api_key(
    key_data: APIKeyCreate,
    db: Session = Depends(get_db),
):
    existing_key = (
        db.query(APIKeyRecord)
        .filter(APIKeyRecord.api_key_id == key_data.api_key_id)
        .first()
    )

    if existing_key:
        raise HTTPException(
            status_code=409,
            detail="API key ID already registered",
        )

    new_key = APIKeyRecord(
        api_key_id=key_data.api_key_id,
        owner=key_data.owner,
        environment=key_data.environment,
        status="ACTIVE",
        created_at=key_data.created_at,
        expires_at=key_data.expires_at,
        last_rotated_at=key_data.last_rotated_at,
    )

    db.add(new_key)

    record_key_history(
        db,
        api_key_id=key_data.api_key_id,
        action="REGISTERED",
        new_status="ACTIVE",
        details="API key registered in KeySentry inventory",
    )

    db.commit()
    db.refresh(new_key)

    return new_key


# ---------------------------------------------------------
# GET API KEY INVENTORY
# ---------------------------------------------------------

@app.get("/api-keys", response_model=list[APIKeyResponse])
def get_api_keys(db: Session = Depends(get_db)):
    return (
        db.query(APIKeyRecord)
        .order_by(APIKeyRecord.id.desc())
        .all()
    )


# ---------------------------------------------------------
# UPDATE API KEY STATUS
# ---------------------------------------------------------

@app.patch("/api-keys/{api_key_id}/status")
def update_api_key_status(
    api_key_id: str,
    status_data: APIKeyStatusUpdate,
    db: Session = Depends(get_db),
):
    key = (
        db.query(APIKeyRecord)
        .filter(APIKeyRecord.api_key_id == api_key_id)
        .first()
    )

    if not key:
        raise HTTPException(
            status_code=404,
            detail="API key not found",
        )

    old_status = key.status

    if old_status == "REVOKED" and status_data.status != "REVOKED":
        raise HTTPException(
            status_code=400,
            detail="A revoked API key cannot be reactivated",
        )

    key.status = status_data.status

    record_key_history(
        db,
        api_key_id=api_key_id,
        action="STATUS_UPDATED",
        old_status=old_status,
        new_status=status_data.status,
        details=(
            f"API key status changed from {old_status} "
            f"to {status_data.status}"
        ),
    )

    db.commit()
    db.refresh(key)

    return {
        "message": "API key status updated successfully",
        "api_key_id": key.api_key_id,
        "status": key.status,
    }


# ---------------------------------------------------------
# CHECK EXPIRED API KEYS
# ---------------------------------------------------------

@app.post("/api-keys/check-expiry")
def check_api_key_expiry(db: Session = Depends(get_db)):
    alerts = detect_expired_api_keys(db)

    return {
        "message": "API key expiry check completed",
        "new_alerts": len(alerts),
        "alerts": [
            {
                "alert_id": alert.alert_id,
                "api_key_id": alert.api_key_id,
                "alert_type": alert.alert_type,
                "risk_score": alert.risk_score,
                "severity": alert.severity,
            }
            for alert in alerts
        ],
    }


# ---------------------------------------------------------
# CHECK UPCOMING API KEY EXPIRY
# ---------------------------------------------------------

@app.post("/api-keys/check-upcoming-expiry")
def check_upcoming_expiry(db: Session = Depends(get_db)):
    alerts = detect_keys_nearing_expiry(db)

    return {
        "message": "Upcoming API key expiry check completed",
        "new_alerts": len(alerts),
        "alerts": [
            {
                "api_key_id": alert.api_key_id,
                "alert_type": alert.alert_type,
                "risk_score": alert.risk_score,
                "severity": alert.severity,
            }
            for alert in alerts
        ],
    }


# ---------------------------------------------------------
# CHECK API KEY ROTATION POLICY
# ---------------------------------------------------------

@app.post("/api-keys/check-rotation")
def check_api_key_rotation(db: Session = Depends(get_db)):
    alerts = detect_stale_api_keys(db)

    return {
        "message": "API key rotation check completed",
        "new_alerts": len(alerts),
        "alerts": [
            {
                "api_key_id": alert.api_key_id,
                "alert_type": alert.alert_type,
                "risk_score": alert.risk_score,
                "severity": alert.severity,
            }
            for alert in alerts
        ],
    }


# ---------------------------------------------------------
# GET API KEY DETAILS
# ---------------------------------------------------------

@app.get("/api-keys/{api_key_id}", response_model=APIKeyResponse)
def get_api_key_details(
    api_key_id: str,
    db: Session = Depends(get_db),
):
    key = (
        db.query(APIKeyRecord)
        .filter(APIKeyRecord.api_key_id == api_key_id)
        .first()
    )

    if not key:
        raise HTTPException(
            status_code=404,
            detail="API key not found",
        )

    return key


# ---------------------------------------------------------
# RECORD API KEY ROTATION METADATA
# ---------------------------------------------------------

@app.patch("/api-keys/{api_key_id}/rotate")
def rotate_api_key(
    api_key_id: str,
    rotation_data: APIKeyRotationUpdate,
    db: Session = Depends(get_db),
):
    key = (
        db.query(APIKeyRecord)
        .filter(APIKeyRecord.api_key_id == api_key_id)
        .first()
    )

    if not key:
        raise HTTPException(
            status_code=404,
            detail="API key not found",
        )

    if key.status == "REVOKED":
        raise HTTPException(
            status_code=400,
            detail="Revoked API keys cannot be rotated",
        )

    rotation_time = rotation_data.last_rotated_at

    if rotation_time.tzinfo is not None:
        rotation_time = rotation_time.astimezone(
            timezone.utc
        ).replace(tzinfo=None)

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    if rotation_time > now:
        raise HTTPException(
            status_code=400,
            detail="Rotation date cannot be in the future",
        )

    old_rotation = key.last_rotated_at
    key.last_rotated_at = rotation_time

    record_key_history(
        db,
        api_key_id=api_key_id,
        action="ROTATION_RECORDED",
        details=(
            f"Rotation metadata updated. Previous value: {old_rotation}; "
            f"New value: {rotation_data.last_rotated_at}"
        ),
    )

    db.commit()
    db.refresh(key)

    return {
        "message": "API key rotation recorded successfully",
        "api_key_id": key.api_key_id,
        "last_rotated_at": (
            key.last_rotated_at.isoformat()
            if key.last_rotated_at
            else None
        ),
    }


# ---------------------------------------------------------
# GET API KEY HISTORY
# ---------------------------------------------------------

@app.get(
    "/api-keys/{api_key_id}/history",
    response_model=list[APIKeyHistoryResponse],
)
def get_api_key_history(
    api_key_id: str,
    db: Session = Depends(get_db),
):
    key = (
        db.query(APIKeyRecord)
        .filter(APIKeyRecord.api_key_id == api_key_id)
        .first()
    )

    if not key:
        raise HTTPException(
            status_code=404,
            detail="API key not found",
        )

    history = (
        db.query(key_history.APIKeyHistory)
        .filter(key_history.APIKeyHistory.api_key_id == api_key_id)
        .order_by(key_history.APIKeyHistory.timestamp.desc())
        .all()
    )

    return history


# ---------------------------------------------------------
# REAL-TIME SECURITY ALERT WEBSOCKET
# ---------------------------------------------------------

@app.websocket("/ws/alerts")
async def alert_websocket(websocket: WebSocket):
    await manager.connect(websocket)

    try:
        while True:
            message = await websocket.receive()
            if message["type"] == "websocket.disconnect":
                break

    except WebSocketDisconnect:
        pass

    finally:
        manager.disconnect(websocket)
