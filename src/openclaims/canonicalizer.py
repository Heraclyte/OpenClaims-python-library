import json
from typing import Any
from dataclasses import asdict
from .models import ClaimEnvelope

def canonicalize_json(obj: Any) -> str:
    """
    Recursively canonicalizes a Python dictionary or primitive into a predictable 
    JSON string matching the Open Claims TS/Swift implementations.
    """
    if obj is None:
        return ""

    # Handle primitive types (strings, ints, bools)
    if not isinstance(obj, (dict, list)):
        # json.dumps ensures strings are wrapped in double quotes 
        # and booleans become 'true'/'false'
        return json.dumps(obj, separators=(',', ':'))

    # Handle arrays (though currently unused in the v0.2 spec, it is supported in TS)
    if isinstance(obj, list):
        elements = [canonicalize_json(item) for item in obj]
        return "[" + ",".join(elements) + "]"

    # Handle dictionaries
    if isinstance(obj, dict):
        # Filter out None values and sort keys alphabetically
        sorted_keys = sorted([k for k, v in obj.items() if v is not None])
        
        pairs = []
        for key in sorted_keys:
            val_str = canonicalize_json(obj[key])
            key_str = json.dumps(key) # Safely quote the key
            pairs.append(f"{key_str}:{val_str}")
            
        return "{" + ",".join(pairs) + "}"

def get_envelope_signable_bytes(envelope: ClaimEnvelope) -> bytes:
    """
    Strips the signature from the envelope, canonicalizes the remaining data, 
    and returns the raw UTF-8 bytes ready for Ed25519 signing or verification.
    """
    # Convert the dataclass to a dictionary
    envelope_dict = asdict(envelope)
    
    # Exclude the signature field before canonicalizing, 
    # matching the Swift excludeSignature flag and TS destructuring
    if 'signature' in envelope_dict:
        del envelope_dict['signature']
        
    canonical_str = canonicalize_json(envelope_dict)
    return canonical_str.encode('utf-8')
