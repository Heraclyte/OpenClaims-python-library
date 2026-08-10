from dataclasses import dataclass
from typing import Optional
from .models import ClaimEnvelope


@dataclass
class VerificationState:
    is_valid: bool
    envelope: Optional[ClaimEnvelope] = None
    error_message: Optional[str] = None
