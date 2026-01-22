import socket
import struct
import time
import random
from protocol_fsm import Protocol, ProtocolState, Opcode, ProtocolPhase, ProtocolError

# Configuration
SERVER_HOST = '127.0.0.1'
SERVER_PORT = 9998

# Client Keys (Must match Server)
CLIENT_KEYS = {
    1: b'Client1MasterKey',
    2: b'Client2MasterKey',
    3: b'Client3MasterKey',
}
# Ensure 16 bytes
for cid in CLIENT_KEYS:
    CLIENT_KEYS[cid] = CLIENT_KEYS[cid].ljust(16, b'\0')[:16]

class Client:
    def __init__(self, client_id, host=SERVER_HOST, port=SERVER_PORT):
        self.client_id = client_id
        if client_id not in CLIENT_KEYS:
            raise ValueError("Unknown Client ID")
        self.master_key = CLIENT_KEYS[client_id]
        self.host = host
        self.port = port
        self.sock = None
        self.state = ProtocolState(client_id, self.master_key)

    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))
        print(f"[*] Client {self.client_id} connected to {self.host}:{self.port}")

    def close(self):
        if self.sock:
            self.sock.close()
            print(f"[*] Client {self.client_id} disconnected")

    def _send_packet(self, opcode, payload):
        packet = Protocol.construct_packet(self.state, opcode, payload, direction_c2s=True)
        # Send length prefix
        self.sock.sendall(struct.pack("!I", len(packet)) + packet)
        
        # We need to return info for key ratcheting:
        # construct_packet makes a new IV every time.
        # But we need that IV for ratcheting.
        # `Protocol.construct_packet` returns the raw bytes.
        # We need to extract the IV from the generated packet to start ratcheting?
        # OR `construct_packet` should return (packet, iv).
        
        # Ah, looking at `protocol_fsm.py`:
        # `construct_packet` returns ONLY bytes.
        # And it generates a random IV inside.
        # Only `parse_and_verify` returns the IV.
        # This is a problem for the SENDER who needs to ratchet using the IV they just sent.
        # "C2S_Mac_R+1 = H(C2S_Mac_R || Nonce_R)"
        # The Sender (Client) needs to know the IV it just used.
        # I need to modify `Protocol.construct_packet` or parse my own packet.
        
        # Let's parse my own packet to get the IV.
        # Header is first 23 bytes. IV is last 16 of header.
        header = packet[:Protocol.HEADER_SIZE]
        iv = header[-16:]
        
        # Also need ciphertext.
        # Packet = Header || Ciphertext || HMAC
        ciphertext_len = len(packet) - Protocol.HEADER_SIZE - Protocol.HMAC_SIZE
        ciphertext = packet[Protocol.HEADER_SIZE : Protocol.HEADER_SIZE + ciphertext_len]
        
        return ciphertext, iv

    def _recv_response(self):
        raw_len = self._recv_exact(4)
        if not raw_len: raise Exception("Connection closed")
        msg_len = struct.unpack("!I", raw_len)[0]
        
        packet_data = self._recv_exact(msg_len)
        if not packet_data: raise Exception("Connection closed")
        
        # Verify
        op, plaintext, ciphertext, iv = Protocol.parse_and_verify_packet(self.state, packet_data, expected_direction_c2s=False)
        return op, plaintext, ciphertext, iv

    def _recv_exact(self, n):
        data = b''
        while len(data) < n:
            packet = self.sock.recv(n - len(data))
            if not packet:
                return None
            data += packet
        return data

    def run_handshake(self):
        print(f"[*] Client {self.client_id} Sending HELLO (Round 0)...")
        # 1. Send Hello
        c2s_ct, c2s_iv = self._send_packet(Opcode.CLIENT_HELLO, b"Hello Server")
        
        # 2. Recv Challenge
        op, payload, s2c_ct, s2c_iv = self._recv_response()
        print(f"[*] Client {self.client_id} Recv: Op={op}, Payload={payload}")
        
        if op != Opcode.SERVER_CHALLENGE:
            raise ProtocolError(f"Expected Challenge, got {op}")
            
        # 3. Ratchet
        status_bytes = struct.pack("B", op)
        self.state.evolution_step(c2s_ct, c2s_iv, payload, status_bytes)
        print(f"[*] Client {self.client_id} Key Ratchet Complete -> Round {self.state.round}")

    def send_burst_data(self, value1, value2):
        print(f"\n[!] Client {self.client_id} STARTING BURST (Reordering Test)...")
        
        # --- PACKET 1 ---
        payload1 = str(value1).encode()
        print(f"[*] Sending Packet 1 (Round {self.state.round})...")
        c2s_ct1, c2s_iv1 = self._send_packet(Opcode.CLIENT_DATA, payload1)
        
        # CRITICAL: Manually ratchet keys without waiting for server response
        # This simulates a "Pipelined" client
        self.state.optimistic_evolution_step(c2s_ct1, c2s_iv1)
        
        # Slight delay to ensure Attacker processing
        time.sleep(0.1) 
        
        # --- PACKET 2 ---
        payload2 = str(value2).encode()
        print(f"[*] Sending Packet 2 (Round {self.state.round})...")
        c2s_ct2, c2s_iv2 = self._send_packet(Opcode.CLIENT_DATA, payload2)
        
        # Now we can try to read responses (which will likely fail or be out of order)
        # But the Attack demonstration happens on the Server side logs.
        print("[!] Burst complete. Check Server/Attacker logs.")
    def send_data(self, value):
        print(f"[*] Client {self.client_id} Sending DATA: {value} (Round {self.state.round})...")
        payload = str(value).encode()
        
        # 1. Send Data
        c2s_ct, c2s_iv = self._send_packet(Opcode.CLIENT_DATA, payload)
        
        # 2. Recv Aggr Response
        op, serv_payload, s2c_ct, s2c_iv = self._recv_response()
        print(f"[*] Client {self.client_id} Recv: Op={op}, AggrResult={serv_payload}")
        
        if op != Opcode.SERVER_AGGR_RESPONSE:
            raise ProtocolError(f"Expected Aggr Response, got {op}")
            
        # 3. Ratchet
        status_bytes = struct.pack("B", op)
        self.state.evolution_step(c2s_ct, c2s_iv, serv_payload, status_bytes)
        print(f"[*] Client {self.client_id} Key Ratchet Complete -> Round {self.state.round}")

if __name__ == "__main__":
    import sys
    cid = 1
    burst_mode = "--burst" in sys.argv
    cid = 1
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        cid = int(sys.argv[1])
        
    client = Client(cid)
    try:
        client.connect()
        client.run_handshake()
        if burst_mode:
            client.send_burst_data(100, 200)
        else:
        # Send a few rounds of data
            for i in range(5):
                val = random.randint(1, 100)
                client.send_data(val)
                time.sleep(0.5) # Simulate delay
            
    except Exception as e:
        print(f"[-] Client Error: {e}")
        import traceback
        traceback.print_exc()
    finally:
        client.close()
