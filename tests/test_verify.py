import pytest
import base64
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from openclaims import attach_claim
from openclaims.verify import verify_claim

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

def test_verify_real_attached_claim(tmp_path):
    # 1. Setup temporary PDF paths using pytest's tmp_path fixture
    input_pdf = tmp_path / "input.pdf"
    output_pdf = tmp_path / "signed_output.pdf"
    create_minimal_pdf(str(input_pdf))

    # 2. Generate a fresh Ed25519 keypair for testing
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    # Export private key as PEM string for attach_claim
    pem_private_key = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    # Export public key as raw 32 bytes for verification
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw, 
        format=serialization.PublicFormat.Raw
    )

    # 3. Attach a real claim using your attach workflow
    attach_claim(
        pdf_input_path=str(input_pdf),
        pdf_output_path=str(output_pdf),
        issuer="https://example.com",
        subject="jan_kowalski",
        private_key=pem_private_key,
        claim_type="credential",
        assertion_type="certification",
        skill="Python Engineering"
    )

    # 4. Verify the newly generated, signed PDF file directly
    result = verify_claim(str(output_pdf), public_bytes)

    # 5. Assertions
    assert result.is_valid is True
    assert result.envelope.claim_type == "credential"
    assert result.envelope.recipient_data.recipient_identifier == "jan_kowalski"
    assert result.error_message is None
