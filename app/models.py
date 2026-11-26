
from sqlalchemy import Column, Integer, String, DateTime
from app.database import Base


class APIEvent(Base):
    __tablename__ = "api_events"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(100), unique=True, nullable=False, index=True)
    api_key_id = Column(String(100), nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    endpoint = Column(String(255), nullable=False)
    method = Column(String(10), nullable=False)
    status_code = Column(Integer, nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(100), unique=True, nullable=False)
    api_key_id = Column(String(100), nullable=False, index=True)
    alert_type = Column(String(100), nullable=False)
    description = Column(String(500), nullable=False)
    source_ip = Column(String(45), nullable=False)
    risk_score = Column(Integer, nullable=False)
    severity = Column(String(20), nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False)

class APIKeyRecord(Base):
    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, index=True)

    api_key_id = Column(
        String(100),
        unique=True,
        nullable=False,
        index=True
    )

    owner = Column(String(150), nullable=False)

    environment = Column(String(30), nullable=False)

    status = Column(
        String(20),
        nullable=False,
        default="ACTIVE"
    )

    created_at = Column(DateTime(timezone=True), nullable=False)

    expires_at = Column(DateTime(timezone=True), nullable=True)

    last_rotated_at = Column(DateTime(timezone=True), nullable=True)
