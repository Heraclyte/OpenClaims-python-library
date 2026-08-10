from typing import Optional, Dict
from .builder import build_payload
from .signer import sign_envelope
from .pdf_engine import PDFEngine

def attach_claim(
    pdf_input_path: str,
    pdf_output_path: str,
    issuer: str,
    subject: str,
    private_key: bytes | str,
    claim_type: str = "credential",
    recipient_type: str = "individual",
    assertion_type: Optional[str] = None,
    skill: Optional[str] = None,
    metadata: Optional[Dict[str, str]] = None
) -> str:
    """
    1. Builds the unsigned ClaimEnvelope.
    2. Cryptographically signs it with an Ed25519 private key.
    3. Incrementally appends the signed payload into the target PDF file.
    Returns the final signed JSON string payload.
    """
    # Step 1: Build the unsigned payload
    envelope = build_payload(
        issuer=issuer,
        claim_type=claim_type,
        subject=subject,
        recipient_type=recipient_type,
        assertion_type=assertion_type,
        skill=skill,
        metadata=metadata
    )
    
    # Step 2: Cryptographically sign the envelope
    signed_json_payload = sign_envelope(envelope, private_key)
    
    # Step 3: Inject the signed payload into the PDF document
    engine = PDFEngine(pdf_input_path, pdf_output_path)
    engine.process(signed_json_payload)
    
    return signed_json_payload
