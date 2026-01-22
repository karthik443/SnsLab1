# Security Analysis

## Protocol Overview
The protocol uses a stateful, symmetric-key architecture to ensure confidentiality, integrity, and command freshness.

## Security Mechanisms

### 1. Confidentiality (AES-128-CBC)
All payloads are encrypted using AES-128 in CBC mode.
*   **IV Generation**: A fresh random IV (16 bytes) is generated for *every* message.
*   **Keys**: Encryption keys are rotated every round (Forward Secrecy property).

### 2. Integrity and Authenticity (HMAC-SHA256)
A massive HMAC-SHA256 tag is appended to every packet.
*   **Coverage**: The HMAC covers the entire Header (Opcode, ID, Round, Dir, IV) and the Encrypted Payload.
*   **Result**: Any tampering with the ciphertext, IV, or header fields (including Round Number) results in verification failure.

### 3. Freshness and Replay Resistance (Round Numbers)
The protocol enforces strict round synchronization.
*   Start at `Round = 0`.
*   Incremented only after successful Exchange (Request + Response).
*   **Replay Defense**: If an attacker records a valid Round `R` packet and replays it later (when state is `R+1` or higher), the server rejects it because the embedded Round Number `R` does not match the expected state.

### 4. Forward Secrecy (Key Ratcheting)
Keys are evolved (ratcheted) after every successful round.
*   `Key_{R+1} = H(Key_R || Data_R)`
*   This ensures that compromise of a future key does not necessarily decrypt past traffic (if the old keys deleted).
*   Also, if an attacker misses a round, they cannot compute future keys (Self-Healing/Desync properties).

## Attack Resistances

### Replay Attack
*   **Scenario**: Attacker captures Packet P (Round 0) and sends it again.
*   **Defense**: Server checks `Header.Round`. If `Header.Round != State.Round`, the packet is rejected instantly.

### Modification Attack
*   **Scenario**: Attacker flips a bit in the Ciphertext.
*   **Defense**: HMAC verification fails because `HMAC(Modified_Ciphertext) != Original_HMAC`. The keys are not attempted, preventing padding oracle attacks (since MAC-then-Decrypt is used, effectively, or rather Check-MAC-Then-Decrypt). Note: We check HMAC *before* decryption.

### Message Reordering
*   **Scenario**: Packets arrive out of order (e.g., Round 1 arrives before Round 0, or duplicates).
*   **Defense**: Strict Round Check. The receiver expects *exactly* `State.Round`. Any packet with `Header.Round != State.Round` is rejected. Since keys rotate every round, out-of-order packets also fail HMAC verification if the round check didn't catch them (but Round check is first).

### Desynchronization / Drop Attack
*   **Scenario**: Attacker drops a packet to make Client and Server keys diverge.
*   **Defense**: 
    1.  If a packet is dropped, the receiver never ratchets.
    2.  If the sender ignores the drop and sends the next packet (encrypted with new keys), the receiver (who still has old keys or is expecting old round) will fail to verify/decrypt.
    3.  The session is terminated immediately upon any failure, preventing "resync" by attacker.
