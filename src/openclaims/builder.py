import uuid
import datetime
from typing import Optional, Dict
from .models import ClaimEnvelope, RecipientData

def build_payload(
    issuer: str,
    claim_type: str,
    subject: str,
    recipient_type: str = "individual",
    assertion_type: Optional[str] = None,
    skill: Optional[str] = None,
    metadata: Optional[Dict[str, str]] = None
) -> ClaimEnvelope:
    """
    Constructs a valid, unsigned ClaimEnvelope from raw inputs.
    Enforces v0.2 spec rules for specific claim types.
    """
    
    # Enforce credential domain requirements
    if claim_type == "credential":
        if not assertion_type or not skill:
            raise ValueError("Error: 'credential' claims strictly require assertion_type and skill.")

    # Generate unique ID and ISO8601 timestamp matching Swift/TS logic[cite: 9]
    claim_id = str(uuid.uuid4())
    
    # Generate timestamp in UTC (e.g., 2026-08-10T07:00:53.584Z)
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    issued_at = now_utc.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    
    recipient = RecipientData(
        recipient_type=recipient_type,
        recipient_identifier=subject
    )
    
    # Return the envelope with signature explicitly set to None[cite: 9]
    return ClaimEnvelope(
        spec_version="v0.2",
        claim_id=claim_id,
        claim_type=claim_type,
        issuer=issuer,
        issued_at=issued_at,
        recipient_data=recipient,
        assertion_type=assertion_type,
        skill=skill,
        metadata=metadata,
        signature=None
    )
