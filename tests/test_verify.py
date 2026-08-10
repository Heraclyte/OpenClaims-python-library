import pytest
from unittest.mock import patch
import base64
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from openclaims.models import ClaimEnvelope, RecipientData
from openclaims.canonicalizer import get_envelope_signable_bytes
from openclaims.verify import verify_claim


@patch("openclaims.verify.extract_claim_payload")
@patch("openclaims.verify.validate_pdf_path")
def test_verify_claim_success(mock_validate, mock_extract):
    # 1. Generowanie jednorazowych kluczy testowych
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )

    # 2. Przygotowanie slownika przypominajacego to co zwraca PDF extractor
    payload_dict = {
        "spec_version": "v0.2",
        "claim_id": "test_id_123",
        "claim_type": "identity",
        "issuer": "https://example.com",
        "issued_at": "2026/08/10",
        "recipient_data": {
            "recipient_type": "individual",
            "recipient_identifier": "jan_kowalski",
        },
    }

    # 3. Uzywamy Twoich narzedzi z Fazy 1 zeby podpisac ten obiekt
    recipient = RecipientData(
        recipient_type=payload_dict["recipient_data"]["recipient_type"],
        recipient_identifier=payload_dict["recipient_data"]["recipient_identifier"],
    )

    envelope = ClaimEnvelope(
        spec_version=payload_dict["spec_version"],
        claim_id=payload_dict["claim_id"],
        claim_type=payload_dict["claim_type"],
        issuer=payload_dict["issuer"],
        issued_at=payload_dict["issued_at"],
        recipient_data=recipient,
    )

    signable_bytes = get_envelope_signable_bytes(envelope)
    signature = private_key.sign(signable_bytes)
    signature_b64 = base64.b64encode(signature).decode("utf8")

    # 4. Dodajemy wygenerowany podpis do slownika
    payload_dict["signature"] = signature_b64

    # 5. Zmuszamy mockowany ekstraktor do zwrocenia naszego testowego slownika
    mock_extract.return_value = payload_dict

    # 6. Testujemy Twoja glowna funkcje
    result = verify_claim("plik_testowy.pdf", public_bytes)

    # 7. Sprawdzamy czy wynik jest poprawny
    assert result.is_valid is True
    assert result.envelope.claim_id == "test_id_123"
    assert result.error_message is None
