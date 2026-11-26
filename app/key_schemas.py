
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field, ConfigDict


class APIKeyCreate(BaseModel):

    api_key_id: str = Field(
        min_length=3,
        max_length=100
    )

    owner: str = Field(
        min_length=2,
        max_length=150
    )

    environment: Literal[
        "DEVELOPMENT",
        "TESTING",
        "PRODUCTION"
    ]

    created_at: datetime

    expires_at: Optional[datetime] = None

    last_rotated_at: Optional[datetime] = None


class APIKeyResponse(BaseModel):

    model_config = ConfigDict(from_attributes=True)

    id: int
    api_key_id: str
    owner: str
    environment: str
    status: str
    created_at: datetime
    expires_at: Optional[datetime]
    last_rotated_at: Optional[datetime]

class APIKeyStatusUpdate(BaseModel):

    status: Literal[
        "ACTIVE",
        "INACTIVE",
        "REVOKED"
    ]

class APIKeyRotationUpdate(BaseModel):
    last_rotated_at: datetime

class APIKeyHistoryResponse(BaseModel):

    model_config = ConfigDict(from_attributes=True)

    id: int
    api_key_id: str
    action: str
    old_status: Optional[str]
    new_status: Optional[str]
    details: Optional[str]
    changed_by: str
    timestamp: datetime
