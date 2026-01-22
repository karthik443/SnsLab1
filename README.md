# Secure Multi-Client Communication Protocol (CS5.470 Lab 1)

This project implements a stateful, symmetric-key-based secure communication protocol between a server and multiple clients. It is designed to resist active network attacks including replay, modification, and desynchronization.

## Architecture

The system consists of three main components:
1.  **Server (`server.py`)**: The trusted entity that accepts client connections and aggregates data. Listens on `127.0.0.1:9999`.
2.  **Attacker / Proxy (`attacks.py`)**: A Man-in-the-Middle (MITM) proxy that listens on `127.0.0.1:9998`. It intercepts client traffic and forwards it to the server (or modifies/drops it).
3.  **Client (`client.py`)**: Connects to the Attacker's proxy port (`9998`) instead of the server directly, simulating a compromised network path.

## Files

*   `server.py`: The secure aggregation server.
*   `client.py`: The secure client (configured to connect to the proxy).
*   `attacks.py`: The MITM proxy server supporting various attack modes.
*   `protocol_fsm.py`: Implements the Protocol Finite State Machine, key ratcheting, and packet logic.
*   `crypto_utils.py`: Core cryptographic primitives (AES-CBC, HMAC-SHA256, Padding).
*   `SECURITY.md`: Detailed security analysis.

## Prerequisites

*   Python 3.x
*   `cryptography` library (`pip install cryptography`)

## Usage

To test the system, you will need three separate terminal windows.

### 1. Start the Server
First, start the real server.
```bash
python3 server.py
# Listens on 9999
```

### 2. Start the Attacker (Proxy)
Start the proxy in one of the attack modes (see below).
```bash
python3 attacks.py --mode [normal|replay|modify|desync]
# Listens on 9998
```

### 3. Start the Client
Connect the client to the proxy.
```bash
python3 client.py [Client_ID]
# Connects to 9998
```

## Attack Scenarios

### Normal Mode (Passthrough)
Verifies that the proxy works correctly without modifying traffic.
```bash
python3 attacks.py --mode normal
```

### Replay Attack
Captures a valid packet (Round 0) and attempts to reinject it later. The server should detect the reused IV or round number mismatch.
```bash
python3 attacks.py --mode replay
```

### Modification Attack
Tampeors with the ciphertext of a passing packet (bit-flipping). The server should detect the invalid HMAC and reject the packet.
```bash
python3 attacks.py --mode modify
```

### Desynchronization Attack (Drop)
Drops a specific packet to cause state desynchronization between client and server.
**Default Behavior**: Drops the Server's response to the first Data packet (Round 1 Response).
```bash
python3 attacks.py --mode desync --desync_type drop
```

### Desynchronization Attack (Reorder)
Buffers a packet and attempts to send packets out of order.
**Behavior**: Buffers the Client's first Data packet (Round 1) and holds it, waiting for the next packet.
```bash
python3 attacks.py --mode desync --desync_type reorder
```

## Verification
- **Success**: The Server logs `HMAC Validation Failed` or `Protocol Error` during attacks, or the Client/Server connection terminates gracefully upon detection.
- **Protocol Robustness**: The State Machine ensures that any invalid state transition (like missing a round or receiving bad MAC) terminates the connection to prevent security breaches.
