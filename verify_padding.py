from crypto_utils import pad, unpad

def test_padding():
    print("Running Padding Verification...")
    
    # 1. Test Padding Always Applied
    # Case A: Empty
    p = pad(b"")
    assert len(p) == 16
    assert p == b"\x10" * 16
    print("[PASS] Empty string padded to 16 bytes.")
    
    # Case B: 1 byte
    p = pad(b"A")
    assert len(p) == 16
    assert p == b"A" + b"\x0f" * 15
    print("[PASS] 1 byte padded to 16 bytes.")
    
    # Case C: 15 bytes
    p = pad(b"A" * 15)
    assert len(p) == 16
    assert p == b"A" * 15 + b"\x01"
    print("[PASS] 15 bytes padded to 16 bytes.")
    
    # Case D: 16 bytes (Full block) -> Should add full block
    p = pad(b"A" * 16)
    assert len(p) == 32
    assert p == b"A" * 16 + b"\x10" * 16
    print("[PASS] 16 bytes padded to 32 bytes (full padding block).")

    # 2. Test Unpadding
    assert unpad(pad(b"hello")) == b"hello"
    print("[PASS] Unpadding reverses Padding.")

    # 3. Test Invalid Padding Detection
    # Case A: Invalid last byte
    try:
        val = b"A" * 15 + b"\x11" # 17 is > 16
        unpad(val)
        print("[FAIL] Did not detect invalid padding length > block_size")
    except ValueError:
        print("[PASS] Detected invalid padding length > block_size")

    try:
        val = b"A" * 15 + b"\x00" # 0 is invalid
        unpad(val)
        print("[FAIL] Did not detect zero padding length")
    except ValueError:
        print("[PASS] Detected zero padding length")

    # Case B: Invalid padding bytes
    try:
        # Last byte says 3, so last 3 bytes should be \x03\x03\x03
        # We provide \x02\x03\x03
        val = b"A" * 13 + b"\x02\x03\x03"
        unpad(val)
        print("[FAIL] Did not detect mismatched padding bytes")
    except ValueError:
        print("[PASS] Detected mismatched padding bytes")

    # Case C: Not multiple of block size
    try:
        val = b"A" * 17
        unpad(val)
        print("[FAIL] Did not detect unaligned block size")
    except ValueError:
        print("[PASS] Detected unaligned block size")

    print("All Padding Tests Passed.")

if __name__ == "__main__":
    test_padding()
