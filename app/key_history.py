
from sqlalchemy import Column, Integer, String, DateTime, Text
from datetime import datetime, timezone

from app.database import Base


class APIKeyHistory(Base):

    __tablename__ = "api_key_history"

    id = Column(Integer, primary_key=True, index=True)

    api_key_id = Column(
        String(100),
        nullable=False,
        index=True
    )

    action = Column(String(50), nullable=False)

    old_status = Column(String(20), nullable=True)

    new_status = Column(String(20), nullable=True)

    details = Column(Text, nullable=True)

    changed_by = Column(String(100), nullable=False)

    timestamp = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
