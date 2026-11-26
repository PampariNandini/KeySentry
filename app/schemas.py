
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field, IPvAnyAddress, ConfigDict


class APIEventCreate(BaseModel):
    api_key_id: str = Field(
        min_length=3,
        max_length=100,
        description="Identifier of the API key, never its actual secret"
    )

    source_ip: IPvAnyAddress

    endpoint: str = Field(
        min_length=1,
        max_length=255
    )

    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]

    status_code: int = Field(ge=100, le=599)

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


class APIEventResponse(APIEventCreate):
    model_config = ConfigDict(from_attributes=True)

    event_id: str