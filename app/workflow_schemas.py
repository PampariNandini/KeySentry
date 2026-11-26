

from pydantic import BaseModel, Field
from typing import Literal


class AlertStatusUpdate(BaseModel):
    status: Literal["NEW", "INVESTIGATING", "RESOLVED"]


class AlertNotesUpdate(BaseModel):
    notes: str = Field(min_length=1, max_length=2000)
