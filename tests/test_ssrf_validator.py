import pytest
from openclaims.ssrf_validator import validate_issuer_url
from openclaims.exceptions import SSRFValidationError


def test_valid_urls():
    validate_issuer_url("https://example.com")
    validate_issuer_url("http://8.8.8.8")
    validate_issuer_url("https://google.com")


def test_invalid_protocols():
    with pytest.raises(SSRFValidationError):
        validate_issuer_url("ftp://example.com")

    with pytest.raises(SSRFValidationError):
        validate_issuer_url("file:///etc/passwd")


def test_metadata_services():
    with pytest.raises(SSRFValidationError):
        validate_issuer_url("http://169.254.169.254")

    with pytest.raises(SSRFValidationError):
        validate_issuer_url("https://metadata.google.internal")


def test_localhost_and_private_ips():
    with pytest.raises(SSRFValidationError):
        validate_issuer_url("http://localhost")

    with pytest.raises(SSRFValidationError):
        validate_issuer_url("http://127.0.0.1")

    with pytest.raises(SSRFValidationError):
        validate_issuer_url("http://10.0.0.5")

    with pytest.raises(SSRFValidationError):
        validate_issuer_url("http://192.168.1.100")

    with pytest.raises(SSRFValidationError):
        validate_issuer_url("http://[::1]")


def test_allow_localhost_flag():
    validate_issuer_url("http://localhost", allow_localhost=True)
    validate_issuer_url("http://127.0.0.1", allow_localhost=True)

    with pytest.raises(SSRFValidationError):
        validate_issuer_url("http://localhost.internal", allow_localhost=True)
