
from sqlalchemy.orm import Session
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from app.models import APIEvent, SecurityAlert, APIKeyRecord



def detect_unusual_ip(db: Session, event: APIEvent):

    # Normalize event timestamp to naive UTC for SQLite.
    event_time = event.timestamp

    if event_time.tzinfo is not None:
        event_time = event_time.astimezone(timezone.utc).replace(
            tzinfo=None
        )

    # Find previous IP addresses used by this API key.
    previous_events = (
        db.query(APIEvent)
        .filter(
            APIEvent.api_key_id == event.api_key_id,
            APIEvent.id != event.id,
            APIEvent.timestamp <= event_time
        )
        .all()
    )

    known_ips = {old.source_ip for old in previous_events}

    # First observed IP becomes the baseline.
    if not known_ips:
        return None

    # Return if this IP has already been used.
    if event.source_ip in known_ips:
        return None

    # Prevent duplicate alerts for this IP within 24 hours.
    cutoff = event_time - timedelta(hours=24)

    existing_alert = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.api_key_id == event.api_key_id,
            SecurityAlert.alert_type == "UNUSUAL_IP",
            SecurityAlert.source_ip == event.source_ip,
            SecurityAlert.timestamp >= cutoff,
            SecurityAlert.timestamp <= event_time
        )
        .first()
    )

    if existing_alert:
        return existing_alert

    alert = SecurityAlert(
        alert_id=str(uuid4()),
        api_key_id=event.api_key_id,
        alert_type="UNUSUAL_IP",
        description=(
            f"API key {event.api_key_id} was used from "
            f"an unfamiliar IP address: {event.source_ip}"
        ),
        source_ip=event.source_ip,
        risk_score=70,
        severity="HIGH",
        timestamp=event_time
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    return alert




def detect_request_spike(db: Session, event: APIEvent):

    threshold = 20
    window_seconds = 60

    # Use the event timestamp instead of the computer's current time.
    event_time = event.timestamp

    # Convert timezone-aware timestamps to naive UTC for SQLite.
    if event_time.tzinfo is not None:
        event_time = event_time.astimezone(timezone.utc).replace(tzinfo=None)

    cutoff = event_time - timedelta(seconds=window_seconds)

    # Count requests within the event's 60-second time window.
    request_count = (
        db.query(APIEvent)
        .filter(
            APIEvent.api_key_id == event.api_key_id,
            APIEvent.timestamp >= cutoff,
            APIEvent.timestamp <= event_time
        )
        .count()
    )

    if request_count < threshold:
        return None

    # Prevent duplicate alerts within the same time window.
    existing_alert = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.api_key_id == event.api_key_id,
            SecurityAlert.alert_type == "REQUEST_SPIKE",
            SecurityAlert.timestamp >= cutoff,
            SecurityAlert.timestamp <= event_time
        )
        .first()
    )

    if existing_alert:
        return existing_alert

    alert = SecurityAlert(
        alert_id=str(uuid4()),
        api_key_id=event.api_key_id,
        alert_type="REQUEST_SPIKE",
        description=(
            f"API key {event.api_key_id} generated "
            f"{request_count} requests within {window_seconds} seconds."
        ),
        source_ip=event.source_ip,
        risk_score=80,
        severity="HIGH",
        timestamp=event_time
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    return alert


def detect_repeated_failures(db: Session, event: APIEvent):

    threshold = 5
    window_seconds = 60

    # Use the event timestamp instead of the computer's current time.
    event_time = event.timestamp

    # Convert timezone-aware timestamps to naive UTC for SQLite.
    if event_time.tzinfo is not None:
        event_time = event_time.astimezone(timezone.utc).replace(tzinfo=None)

    cutoff = event_time - timedelta(seconds=window_seconds)

    # Count failed requests within the event's 60-second time window.
    failure_count = (
        db.query(APIEvent)
        .filter(
            APIEvent.api_key_id == event.api_key_id,
            APIEvent.status_code.in_([401, 403]),
            APIEvent.timestamp >= cutoff,
            APIEvent.timestamp <= event_time
        )
        .count()
    )

    if failure_count < threshold:
        return None

    # Prevent duplicate alerts within the same time window.
    existing_alert = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.api_key_id == event.api_key_id,
            SecurityAlert.alert_type == "REPEATED_FAILURES",
            SecurityAlert.timestamp >= cutoff,
            SecurityAlert.timestamp <= event_time
        )
        .first()
    )

    if existing_alert:
        return existing_alert

    alert = SecurityAlert(
        alert_id=str(uuid4()),
        api_key_id=event.api_key_id,
        alert_type="REPEATED_FAILURES",
        description=(
            f"API key {event.api_key_id} generated "
            f"{failure_count} unauthorized or forbidden requests "
            f"within {window_seconds} seconds."
        ),
        source_ip=event.source_ip,
        risk_score=85,
        severity="HIGH",
        timestamp=event_time
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    return alert


def detect_dormant_key(db: Session, event: APIEvent):

    dormant_days = 30

    # Normalize event timestamp to naive UTC for SQLite.
    current_time = event.timestamp

    if current_time.tzinfo is not None:
        current_time = current_time.astimezone(timezone.utc).replace(
            tzinfo=None
        )

    cutoff = current_time - timedelta(days=dormant_days)

    # Find the most recent previous event for this API key.
    previous_event = (
        db.query(APIEvent)
        .filter(
            APIEvent.api_key_id == event.api_key_id,
            APIEvent.id != event.id,
            APIEvent.timestamp < current_time
        )
        .order_by(APIEvent.timestamp.desc(), APIEvent.id.desc())
        .first()
    )

    # A key with no previous activity is not considered dormant.
    if previous_event is None:
        return None

    previous_time = previous_event.timestamp

    if previous_time.tzinfo is not None:
        previous_time = previous_time.astimezone(timezone.utc).replace(
            tzinfo=None
        )

    # Check whether the inactivity period reached 30 days.
    if previous_time > cutoff:
        return None

    # Prevent duplicate alerts for the same dormant period.
    existing_alert = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.api_key_id == event.api_key_id,
            SecurityAlert.alert_type == "DORMANT_KEY_ACTIVITY",
            SecurityAlert.timestamp >= cutoff,
            SecurityAlert.timestamp <= current_time
        )
        .first()
    )

    if existing_alert:
        return existing_alert

    # Create a critical security alert.
    alert = SecurityAlert(
        alert_id=str(uuid4()),
        api_key_id=event.api_key_id,
        alert_type="DORMANT_KEY_ACTIVITY",
        description=(
            f"Dormant API key {event.api_key_id} became active again "
            f"after at least {dormant_days} days of inactivity."
        ),
        source_ip=event.source_ip,
        risk_score=90,
        severity="CRITICAL",
        timestamp=current_time
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    return alert

from app.models import APIKeyRecord


def detect_expired_api_keys(db: Session):

    current_time = datetime.now(timezone.utc).replace(tzinfo=None)

    # Retrieve active keys that have an expiry date.
    active_keys = (
        db.query(APIKeyRecord)
        .filter(
            APIKeyRecord.status == "ACTIVE",
            APIKeyRecord.expires_at.isnot(None)
        )
        .all()
    )

    generated_alerts = []

    for key in active_keys:

        expiry_time = key.expires_at

        if expiry_time.tzinfo is not None:
            expiry_time = expiry_time.astimezone(timezone.utc).replace(
                tzinfo=None
            )

        if expiry_time > current_time:
            continue

        description = (
            f"API key {key.api_key_id} has passed "
            f"its expiry date ({expiry_time.isoformat()}) "
            f"but is still marked ACTIVE."
        )

        # Avoid duplicate alerts for the same expiry date.
        existing_alert = (
            db.query(SecurityAlert)
            .filter(
                SecurityAlert.api_key_id == key.api_key_id,
                SecurityAlert.alert_type == "EXPIRED_API_KEY",
                SecurityAlert.description == description
            )
            .first()
        )

        if existing_alert:
            continue

        alert = SecurityAlert(
            alert_id=str(uuid4()),
            api_key_id=key.api_key_id,
            alert_type="EXPIRED_API_KEY",
            description=description,
            source_ip="UNKNOWN",
            risk_score=90,
            severity="CRITICAL",
            timestamp=current_time
        )

        db.add(alert)
        generated_alerts.append(alert)

    db.commit()

    return generated_alerts


def detect_keys_nearing_expiry(db: Session):

    current_time = datetime.now(timezone.utc).replace(tzinfo=None)
    expiry_limit = current_time + timedelta(days=7)

    active_keys = (
        db.query(APIKeyRecord)
        .filter(
            APIKeyRecord.status == "ACTIVE",
            APIKeyRecord.expires_at.isnot(None)
        )
        .all()
    )

    generated_alerts = []

    for key in active_keys:

        expiry_time = key.expires_at

        if expiry_time.tzinfo is not None:
            expiry_time = expiry_time.astimezone(timezone.utc).replace(
                tzinfo=None
            )

        if not (current_time <= expiry_time <= expiry_limit):
            continue

        description = (
            f"API key {key.api_key_id} will expire on "
            f"{expiry_time.isoformat()}. Rotation is recommended."
        )

        # Avoid duplicate alerts for the same expiry date.
        existing_alert = (
            db.query(SecurityAlert)
            .filter(
                SecurityAlert.api_key_id == key.api_key_id,
                SecurityAlert.alert_type == "KEY_EXPIRING_SOON",
                SecurityAlert.description == description
            )
            .first()
        )

        if existing_alert:
            continue

        alert = SecurityAlert(
            alert_id=str(uuid4()),
            api_key_id=key.api_key_id,
            alert_type="KEY_EXPIRING_SOON",
            description=description,
            source_ip="UNKNOWN",
            risk_score=60,
            severity="MEDIUM",
            timestamp=current_time
        )

        db.add(alert)
        generated_alerts.append(alert)

    db.commit()

    return generated_alerts


def detect_stale_api_keys(db: Session):

    current_time = datetime.now(timezone.utc).replace(tzinfo=None)
    rotation_limit = current_time - timedelta(days=90)

    active_keys = (
        db.query(APIKeyRecord)
        .filter(APIKeyRecord.status == "ACTIVE")
        .all()
    )

    generated_alerts = []

    for key in active_keys:

        # If the key has never been rotated, use its creation date.
        last_rotation = key.last_rotated_at or key.created_at

        if last_rotation.tzinfo is not None:
            last_rotation = last_rotation.astimezone(timezone.utc).replace(
                tzinfo=None
            )

        if last_rotation > rotation_limit:
            continue

        description = (
            f"API key {key.api_key_id} has not been rotated "
            f"since {last_rotation.isoformat()}."
        )

        # Avoid duplicate alerts for the same rotation date.
        existing_alert = (
            db.query(SecurityAlert)
            .filter(
                SecurityAlert.api_key_id == key.api_key_id,
                SecurityAlert.alert_type == "STALE_API_KEY",
                SecurityAlert.description == description
            )
            .first()
        )

        if existing_alert:
            continue

        alert = SecurityAlert(
            alert_id=str(uuid4()),
            api_key_id=key.api_key_id,
            alert_type="STALE_API_KEY",
            description=description,
            source_ip="UNKNOWN",
            risk_score=70,
            severity="HIGH",
            timestamp=current_time
        )

        db.add(alert)
        generated_alerts.append(alert)

    db.commit()

    return generated_alerts



def detect_multiple_ip_addresses(db: Session, event: APIEvent):

    window_minutes = 5
    threshold = 3

    # Normalize event timestamp to naive UTC for SQLite.
    current_time = event.timestamp

    if current_time.tzinfo is not None:
        current_time = current_time.astimezone(
            timezone.utc
        ).replace(tzinfo=None)

    cutoff = current_time - timedelta(minutes=window_minutes)

    # Retrieve events within the five-minute window.
    recent_events = (
        db.query(APIEvent)
        .filter(
            APIEvent.api_key_id == event.api_key_id,
            APIEvent.timestamp >= cutoff,
            APIEvent.timestamp <= current_time
        )
        .all()
    )

    # Count unique source IP addresses.
    unique_ips = {
        item.source_ip for item in recent_events
    }

    if len(unique_ips) < threshold:
        return None

    # Prevent duplicate alerts within this time window.
    existing_alert = (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.api_key_id == event.api_key_id,
            SecurityAlert.alert_type == "MULTIPLE_IP_ADDRESSES",
            SecurityAlert.timestamp >= cutoff,
            SecurityAlert.timestamp <= current_time
        )
        .first()
    )

    if existing_alert:
        return None

    alert = SecurityAlert(
        alert_id=str(uuid4()),
        api_key_id=event.api_key_id,
        alert_type="MULTIPLE_IP_ADDRESSES",
        description=(
            f"API key {event.api_key_id} was accessed from "
            f"{len(unique_ips)} different IP addresses "
            f"within {window_minutes} minutes."
        ),
        source_ip=event.source_ip,
        risk_score=80,
        severity="HIGH",
        timestamp=current_time
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    return alert




