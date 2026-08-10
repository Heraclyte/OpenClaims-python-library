from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

def normalize_private_key(key_input: bytes | str) -> Ed25519PrivateKey:
    """
    Loads an Ed25519 private key from either a raw 32-byte array 
    or a standard PKCS#8 PEM string/byte array.
    """
    # Convert string to bytes if necessary
    if isinstance(key_input, str):
        key_input = key_input.encode('utf-8')
        
    # Handle raw 32-byte seeds
    if len(key_input) == 32:
        return Ed25519PrivateKey.from_private_bytes(key_input)
        
    # Handle PEM formatted keys
    try:
        key = load_pem_private_key(key_input, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Provided PEM is not an Ed25519 private key.")
        return key
    except Exception as e:
        raise ValueError(f"Invalid private key format: {e}")

def normalize_public_key(key_input: bytes | str) -> Ed25519PublicKey:
    """
    Loads an Ed25519 public key from either a raw 32-byte array 
    or a standard SPKI PEM string/byte array.
    """
    if isinstance(key_input, str):
        key_input = key_input.encode('utf-8')
        
    # Handle raw 32-byte public keys
    if len(key_input) == 32:
        return Ed25519PublicKey.from_public_bytes(key_input)
        
    # Handle PEM formatted keys
    try:
        key = load_pem_public_key(key_input)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Provided PEM is not an Ed25519 public key.")
        return key
    except Exception as e:
        raise ValueError(f"Invalid public key format: {e}")
