from dataclasses import dataclass
from typing import Optional, Dict

@dataclass
class RecipientData:
    recipient_type: str
    recipient_identifier: str

@dataclass
class ClaimEnvelope:
    spec_version: str
    claim_id: str
    claim_type: str
    issuer: str
    issued_at: str
    recipient_data: RecipientData
    
    # Optional fields default to None
    assertion_type: Optional[str] = None
    skill: Optional[str] = None
    metadata: Optional[Dict[str, str]] = None
    signature: Optional[str] = None
