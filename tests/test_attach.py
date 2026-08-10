import os
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from openclaims import attach_claim

def create_minimal_pdf(filepath: str) -> None:
    """Generates a minimal valid PDF file for testing purposes."""
    minimal_pdf_content = (
        b"%PDF-1.4\n"
        b"1 0 obj\n"
        b"<< /Type /Catalog /Pages 2 0 R >>\n"
        b"endobj\n"
        b"2 0 obj\n"
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>\n"
        b"endobj\n"
        b"3 0 obj\n"
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\n"
        b"endobj\n"
        b"xref\n"
        b"0 4\n"
        b"0000000000 65535 f \r\n"
        b"0000000009 00000 n \r\n"
        b"0000000058 00000 n \r\n"
        b"0000000115 00000 n \r\n"
        b"trailer\n"
        b"<< /Size 4 /Root 1 0 R >>\n"
        b"startxref\n"
        b"190\n"
        b"%%EOF"
    )
    with open(filepath, "wb") as f:
        f.write(minimal_pdf_content)

def test_end_to_end_attach(tmp_path):
    """Test the complete Phase 2 workflow: build, sign, and inject into a PDF."""
    # Setup temporary input and output paths using pytest's built-in tmp_path fixture
    input_pdf = tmp_path / "input.pdf"
    output_pdf = tmp_path / "output_signed.pdf"
    
    create_minimal_pdf(str(input_pdf))
    
    # Generate a test Ed25519 private key (PEM format)
    private_key = Ed25519PrivateKey.generate()
    pem_key = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')
    
    # Execute the high-level orchestrator
    payload_str = attach_claim(
        pdf_input_path=str(input_pdf),
        pdf_output_path=str(output_pdf),
        issuer="https://university.edu",
        subject="student@example.com",
        private_key=pem_key,
        claim_type="credential",
        assertion_type="certification",
        skill="Advanced Robotics",
        metadata={"grade": "A+"}
    )
    
    # Assertions
    assert os.path.exists(output_pdf)
    assert "https://university.edu" in payload_str
    assert "Advanced Robotics" in payload_str
    assert "signature" in payload_str
    
    # Verify that the output PDF contains our Open Claims subtype and payload
    with open(output_pdf, "rb") as f:
        output_data = f.read()
        
    assert b"/Subtype /OpenClaims" in output_data
    assert b"%%EOF" in output_data
