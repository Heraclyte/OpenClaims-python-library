import re
import json
from .exceptions import CorruptedMetadataError


def extract_claim_payload(file_path: str) -> dict:
    try:
        with open(file_path, "rb") as f:
            content = f.read()
    except Exception as e:
        raise CorruptedMetadataError(f"Failed to open file: {e}")

    # Wyrazenie regularne szukajace obiektu OpenClaims i wyciagajace to co jest w nawiasach
    pattern = b"/OpenClaims.*?/Payload\\s*\\((.*?)\\)"
    match = re.search(pattern, content, re.DOTALL)

    if not match:
        raise CorruptedMetadataError("File does not contain an OpenClaims structure.")

    raw_payload = match.group(1)

    # Usuwanie znakow ucieczki z nawiasow i ukosnikow wprowadzonych przez format PDF
    cleaned_payload = (
        raw_payload.replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
    )

    try:
        json_str = cleaned_payload.decode("utf8")
        return json.loads(json_str)
    except Exception as e:
        raise CorruptedMetadataError(f"JSON decoding failed: {e}")
