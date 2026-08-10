from .validator import validate_pdf_path
from .pdf_extractor import extract_claim_payload
from .models import ClaimEnvelope, RecipientData
from .state import VerificationState
from .crypto import normalize_public_key, verify_signature
from .exceptions import OpenClaimsError
from .ssrf_validator import validate_issuer_url


def verify_claim(file_path: str, public_key_input: bytes | str) -> VerificationState:
    try:
        validate_pdf_path(file_path)
        pub_key = normalize_public_key(public_key_input)
        payload_dict = extract_claim_payload(file_path)

        issuer_url = payload_dict.get("issuer", "")
        validate_issuer_url(issuer_url, allow_localhost=False)

        recipient_dict = payload_dict.get("recipient_data", {})
        recipient = RecipientData(
            recipient_type=recipient_dict.get("recipient_type", ""),
            recipient_identifier=recipient_dict.get("recipient_identifier", ""),
        )

        envelope = ClaimEnvelope(
            spec_version=payload_dict.get("spec_version", ""),
            claim_id=payload_dict.get("claim_id", ""),
            claim_type=payload_dict.get("claim_type", ""),
            issuer=payload_dict.get("issuer", ""),
            issued_at=payload_dict.get("issued_at", ""),
            recipient_data=recipient,
            assertion_type=payload_dict.get("assertion_type"),
            skill=payload_dict.get("skill"),
            metadata=payload_dict.get("metadata"),
            signature=payload_dict.get("signature"),
        )

        is_valid = verify_signature(envelope, pub_key)

        if is_valid:
            return VerificationState(is_valid=True, envelope=envelope)
        else:
            return VerificationState(
                is_valid=False,
                envelope=envelope,
                error_message="Cryptographic verification failed.",
            )

    except OpenClaimsError as e:
        return VerificationState(is_valid=False, error_message=str(e))
    except Exception as e:
        return VerificationState(
            is_valid=False, error_message=f"Critical verification error: {e}"
        )
