import pytest
from openclaims.builder import build_payload

def test_build_payload_success():
    """Test that a valid credential payload is built correctly."""
    payload = build_payload(
        issuer="https://example.com",
        claim_type="credential",
        subject="user_123",
        assertion_type="certification",
        skill="Python SDK Development"
    )
    
    # Assert the data was populated correctly
    assert payload.issuer == "https://example.com"
    assert payload.claim_type == "credential"
    assert payload.recipient_data.recipient_identifier == "user_123"
    
    # Assert auto-generated fields exist
    assert payload.claim_id is not None
    assert payload.issued_at is not None
    
    # Assert signature is initialized to None
    assert payload.signature is None

def test_build_payload_missing_credential_fields():
    """Test that missing required fields for 'credential' raises an error."""
    # pytest.raises catches the specific error to ensure our validation works
    with pytest.raises(ValueError, match="strictly require assertion_type and skill"):
        build_payload(
            issuer="https://example.com",
            claim_type="credential",
            subject="user_123",
            assertion_type="certification"
            # skill is missing
        )
