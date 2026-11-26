
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from datetime import datetime, timezone

from app.database import Base


class AlertWorkflow(Base):
    __tablename__ = "alert_workflows"

    id = Column(Integer, primary_key=True, index=True)

    alert_id = Column(
        String(100),
        ForeignKey("security_alerts.alert_id"),
        unique=True,
        nullable=False,
        index=True
    )

    status = Column(
        String(20),
        nullable=False,
        default="NEW"
    )

    investigation_notes = Column(Text, nullable=True)

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
