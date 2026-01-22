import struct
from enum import Enum, auto
import hmac
from crypto_utils import (
    pad, unpad, encrypt_aes_cbc, decrypt_aes_cbc, 
    hmac_sha256, hash_sha256, get_random_bytes
)

# --------------------------------------------------------------------------
# Constants and Enums
# --------------------------------------------------------------------------

class ProtocolPhase(Enum):
    INIT = auto()
    ACTIVE = auto()
    TERMINATED = auto()

class Opcode:
    CLIENT_HELLO = 10
    SERVER_CHALLENGE = 20
    CLIENT_DATA = 30
    SERVER_AGGR_RESPONSE = 40
    KEY_DESYNC_ERROR = 50
    TERMINATE = 60

class ProtocolError(Exception):
    """Base class for protocol failures (HMAC, Round, Padding, etc)"""
    pass

# --------------------------------------------------------------------------
# Protocol State Management
# --------------------------------------------------------------------------

class ProtocolState:
    def __init__(self, client_id: int, master_key: bytes):
        self.client_id = client_id
        self.master_key = master_key
        self.round = 0
        self.phase = ProtocolPhase.INIT
        
        # Session Keys (Derived from Master Key)
        self.c2s_enc_key = None
        self.c2s_mac_key = None
        self.s2c_enc_key = None
        self.s2c_mac_key = None
        
        # Initialize 0-round keys immediately
        self._initialize_keys()

    def _initialize_keys(self):
        """
        Derive initial keys using Master Key.
        C2S_Enc_0 = H(K_i || "C2S-ENC")
        ...
        """
        # AES Keys (16 bytes) -> Truncate SHA256
        self.c2s_enc_key = hash_sha256(self.master_key + b"C2S-ENC")[:16]
        self.s2c_enc_key = hash_sha256(self.master_key + b"S2C-ENC")[:16]

        # MAC Keys (32 bytes) -> Full SHA256
        self.c2s_mac_key = hash_sha256(self.master_key + b"C2S-MAC")
        self.s2c_mac_key = hash_sha256(self.master_key + b"S2C-MAC")

    def optimistic_evolution_step(self, c2s_ciphertext: bytes, c2s_iv: bytes):
        """
        FORCE updates the Sending Keys (C2S) based on the client's own last message,
        ignoring the Server's response requirements. 
        Used ONLY for simulating attacks (burst sending).
        """
        # Update C2S Keys (Sender side)
        self.c2s_enc_key = hash_sha256(self.c2s_enc_key + c2s_ciphertext)[:16]
        self.c2s_mac_key = hash_sha256(self.c2s_mac_key + c2s_iv)
        
        # We also need to update S2C keys to keep state consistent, 
        # even though we haven't received data. We can use dummy data 
        # or just hope the server rejects us before we need to read a response.
        # For the purpose of the attack (sending C2S), we technically don't need S2C keys yet.
        
        self.round += 1
        
    def evolution_step(self, c2s_ciphertext: bytes, c2s_iv: bytes, s2c_data: bytes, s2c_status_code: bytes):
        """
        Perform key evolution.
        """
        # C2S Evolution
        # C2S_Enc_R+1 = H(C2S_Enc_R || Ciphertext_R)
        self.c2s_enc_key = hash_sha256(self.c2s_enc_key + c2s_ciphertext)[:16]
        
        # C2S_Mac_R+1 = H(C2S_Mac_R || Nonce_R)
        # Nonce is IV from Client message
        self.c2s_mac_key = hash_sha256(self.c2s_mac_key + c2s_iv)
        
        # S2C Evolution
        # S2C_Enc_R+1 = H(S2C_Enc_R || AggregatedData_R)
        self.s2c_enc_key = hash_sha256(self.s2c_enc_key + s2c_data)[:16]
        
        # S2C_Mac_R+1 = H(S2C_Mac_R || StatusCode_R)
        self.s2c_mac_key = hash_sha256(self.s2c_mac_key + s2c_status_code)
        
        self.round += 1
        # print(f"DEBUG: Keys ratcheted to Round {self.round}")


# --------------------------------------------------------------------------
# Packet Construction & Parsing
# --------------------------------------------------------------------------

class Protocol:
    # Packet Format:
    # Opcode(1) | ClientID(1) | Round(4) | Direction(1) | IV(16) | Ciphertext(...) | HMAC(32)
    # Header Length = 1+1+4+1+16 = 23 bytes
    HEADER_STRUCT = ">BBI B 16s" # > = Big Endian. B=uchar, I=uint, 16s=16bytes
    HEADER_SIZE = struct.calcsize(HEADER_STRUCT)
    HMAC_SIZE = 32

    @staticmethod
    def construct_packet(state: ProtocolState, opcode: int, plaintext: bytes, direction_c2s: bool) -> bytes:
        """
        Constructs a packet:
        1. Pad Plaintext
        2. Generate IV
        3. Encrypt
        4. Build Header
        5. Compute HMAC
        6. Return complete bytes
        """
        padded_payload = pad(plaintext)
        iv = get_random_bytes(16)
        
        # Select correct keys
        if direction_c2s:
            enc_key = state.c2s_enc_key
            mac_key = state.c2s_mac_key
            dir_byte = 1
        else:
            enc_key = state.s2c_enc_key
            mac_key = state.s2c_mac_key
            dir_byte = 2

        ciphertext = encrypt_aes_cbc(enc_key, iv, padded_payload)
        
        header_bytes = struct.pack(
            Protocol.HEADER_STRUCT,
            opcode,
            state.client_id,
            state.round,
            dir_byte,
            iv
        )
        
        msg_to_mac = header_bytes + ciphertext
        mac_tag = hmac_sha256(mac_key, msg_to_mac)
        
        return msg_to_mac + mac_tag

    @staticmethod
    def parse_and_verify_packet(state: ProtocolState, packet_data: bytes, expected_direction_c2s: bool) -> tuple[int, bytes, bytes, bytes]:
        """
        Parses packet, verifies HMAC, Round, Direction.
        Decrypts and unpads payload.
        Returns (Opcode, PlaintextPayload, Ciphertext, IV)
        Note: Returns Ciphertext and IV to allow Key Evolution later.
        """
        if len(packet_data) < Protocol.HEADER_SIZE + Protocol.HMAC_SIZE:
             # Just raise error, don't terminate state here (caller handles logic)
             raise ProtocolError("Packet too short")

        received_mac = packet_data[-Protocol.HMAC_SIZE:]
        content_len = len(packet_data) - Protocol.HMAC_SIZE
        msg_content = packet_data[:content_len]
        
        # 1. Parse Header (to check Round/Dir per requirement)
        header = msg_content[:Protocol.HEADER_SIZE]
        if len(header) < Protocol.HEADER_SIZE:
             state.phase = ProtocolPhase.TERMINATED
             raise ProtocolError("Header too short")
             
        opcode, client_id, msg_round, msg_dir, iv = struct.unpack(Protocol.HEADER_STRUCT, header)
        
        # 2. Verify Round and Direction (Step 1 in Requirement)
        if msg_round != state.round:
            state.phase = ProtocolPhase.TERMINATED
            raise ProtocolError(f"Round Mismatch: Expected {state.round}, Got {msg_round}")
            
        expected_dir = 1 if expected_direction_c2s else 2
        if msg_dir != expected_dir:
            state.phase = ProtocolPhase.TERMINATED
            raise ProtocolError(f"Direction Mismatch: Expected {expected_dir}, Got {msg_dir}")

        # 3. Select Keys
        if expected_direction_c2s:
            mac_key = state.c2s_mac_key
            enc_key = state.c2s_enc_key
        else:
            mac_key = state.s2c_mac_key
            enc_key = state.s2c_enc_key

        # 4. Verify HMAC (Step 2 in Requirement)
        computed_mac = hmac_sha256(mac_key, msg_content)
        if not hmac.compare_digest(computed_mac, received_mac):
            state.phase = ProtocolPhase.TERMINATED
            raise ProtocolError("HMAC Validation Failed")
            
        # 5. Verify Client ID (Optional)
        if client_id != state.client_id:
            state.phase = ProtocolPhase.TERMINATED
            raise ProtocolError(f"Client ID Mismatch: Expected {state.client_id}, Got {client_id}")

        # 6. Decrypt (Step 4 in Requirement)
        ciphertext = msg_content[Protocol.HEADER_SIZE:]
        try:
            padded_plaintext = decrypt_aes_cbc(enc_key, iv, ciphertext)
            plaintext = unpad(padded_plaintext)
        except Exception as e:
            state.phase = ProtocolPhase.TERMINATED
            raise ProtocolError(f"Decryption/Padding Error: {str(e)}")

        return opcode, plaintext, ciphertext, iv
