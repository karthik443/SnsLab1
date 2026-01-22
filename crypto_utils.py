import os
import hashlib
import hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# --------------------------------------------------------------------------
# 1. Manual PKCS#7 Padding
# --------------------------------------------------------------------------

def pad(data: bytes, block_size: int = 16) -> bytes:
    """
    Applies PKCS#7 padding to the data.
    Each padding byte must equal the padding length.
    """
    if not isinstance(data, bytes):
        raise TypeError("Data to pad must be bytes")
    
    pad_len = block_size - (len(data) % block_size)
    # The value of each padding byte is the length of the padding
    padding = bytes([pad_len] * pad_len)
    return data + padding

def unpad(data: bytes, block_size: int = 16) -> bytes:
    """
    Removes and validates PKCS#7 padding.
    Raises ValueError if padding is invalid.
    """
    if not isinstance(data, bytes):
        raise TypeError("Data to unpad must be bytes")
    if len(data) == 0:
        raise ValueError("Data is empty")
    if len(data) % block_size != 0:
        raise ValueError("Data length is not a multiple of block size")

    pad_len = data[-1]
    
    # Padding length must be between 1 and block_size
    if pad_len == 0 or pad_len > block_size:
        raise ValueError(f"Invalid padding length byte: {pad_len}")
    
    # Check that all padding bytes are correct
    padding = data[-pad_len:]
    expected_padding = bytes([pad_len] * pad_len)
    
    if padding != expected_padding:
        raise ValueError("Invalid padding bytes")
        
    return data[:-pad_len]

# --------------------------------------------------------------------------
# 2. AES-128-CBC Primitives
# --------------------------------------------------------------------------

def encrypt_aes_cbc(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """
    Encrypts plaintext using AES-128-CBC.
    Plaintext must be already padded.
    """
    if len(key) != 16:
        raise ValueError("Key must be 16 bytes for AES-128")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
        
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return ciphertext

def decrypt_aes_cbc(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypts ciphertext using AES-128-CBC.
    Returns padded plaintext.
    """
    if len(key) != 16:
        raise ValueError("Key must be 16 bytes for AES-128")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
        
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    return plaintext

# --------------------------------------------------------------------------
# 3. HMAC-SHA256 and Hashing
# --------------------------------------------------------------------------

def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """
    Computes HMAC-SHA256 over the message using the key.
    Returns the raw digest bytes (32 bytes).
    """
    return hmac.new(key, message, hashlib.sha256).digest()

def hash_sha256(data: bytes) -> bytes:
    """
    Computes SHA256 hash of data.
    Used for key derivation.
    """
    return hashlib.sha256(data).digest()

# --------------------------------------------------------------------------
# 4. Utilities
# --------------------------------------------------------------------------

def get_random_bytes(n: int) -> bytes:
    """
    Returns n bytes of cryptographically secure random data.
    """
    return os.urandom(n)

# Validates that we are using the correct crypto library versions if needed
if __name__ == "__main__":
    print("Crypto utilities loaded successfully.")
    # Test padding
    test_data = b"hello"
    padded = pad(test_data)
    print(f"Padded 'hello': {padded.hex()}")
    unpadded = unpad(padded)
    print(f"Unpadded: {unpadded}")
    assert unpadded == test_data
    print("Padding test passed.")
