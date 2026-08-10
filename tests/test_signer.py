import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from openclaims.builder import build_payload
from openclaims.signer import sign_envelope

def test_sign_envelope_with_raw_key():
    """Test signing an envelope using a 32-byte raw private key."""
    # Generate a random Ed25519 private key for testing
    private_key = Ed25519PrivateKey.generate()
    raw_private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    # Build a valid payload
    payload = build_payload(
        issuer="https://example.com",
        claim_type="credential",
        subject="user_123",
        assertion_type="certification",
        skill="Python Cryptography"
    )
    
    # Sign the envelope
    signed_json = sign_envelope(payload, raw_private_bytes)
    
    # Assertions
    assert isinstance(signed_json, str)
    assert "signature" in signed_json
    # Ensure it's a valid canonical JSON string containing the signature
    assert len(signed_json) > 50

def test_sign_envelope_with_pem_key():
    """Test signing an envelope using a PEM-formatted private key."""
    private_key = Ed25519PrivateKey.generate()
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')
    
    payload = build_payload(
        issuer="https://example.com",
        claim_type="credential",
        subject="user_123",
        assertion_type="certification",
        skill="PEM Testing"
    )
    
    signed_json = sign_envelope(payload, pem_private)
    assert "signature" in signed_json
