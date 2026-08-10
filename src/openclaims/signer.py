import base64
from .models import ClaimEnvelope
from .canonicalizer import get_envelope_signable_bytes
from .crypto import normalize_private_key
from .canonicalizer import canonicalize_json

def sign_envelope(envelope: ClaimEnvelope, private_key_input: bytes | str) -> str:
    """
    Takes an unsigned ClaimEnvelope, extracts its canonical signable bytes,
    signs them using an Ed25519 private key, injects the base64 signature, 
    and returns the final canonical JSON string.
    """
    # 1. Normalize the private key (supports raw bytes or PEM strings)
    private_key = normalize_private_key(private_key_input)
    
    # 2. Extract canonical bytes (excluding the signature field)
    signable_bytes = get_envelope_signable_bytes(envelope)
    
    # 3. Generate Ed25519 signature
    signature_bytes = private_key.sign(signable_bytes)
    
    # 4. Base64 encode the signature matching TS/Swift behavior
    signature_base64 = base64.b64encode(signature_bytes).decode('utf-8')
    
    # 5. Re-instantiate the envelope with the signature included
    # We create a dictionary copy and inject the signature
    envelope_dict = {
        "spec_version": envelope.spec_version,
        "claim_id": envelope.claim_id,
        "claim_type": envelope.claim_type,
        "issuer": envelope.issuer,
        "issued_at": envelope.issued_at,
        "recipient_data": {
            "recipient_type": envelope.recipient_data.recipient_type,
            "recipient_identifier": envelope.recipient_data.recipient_identifier
        },
        "assertion_type": envelope.assertion_type,
        "skill": envelope.skill,
        "metadata": envelope.metadata,
        "signature": signature_base64
    }
    
    # 6. Produce the final canonical JSON string ready for PDF injection
    return canonicalize_json(envelope_dict)
