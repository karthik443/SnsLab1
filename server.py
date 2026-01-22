import socket
import threading
import struct
import time
from collections import defaultdict
from protocol_fsm import Protocol, ProtocolState, Opcode, ProtocolPhase, ProtocolError

# Configuration
HOST = '127.0.0.1'
PORT = 9999

# Master Keys database (In real world, loaded from secure storage)
# For this lab, we hardcode a few for testing.
# Client ID -> Master Key (16 bytes)
CLIENT_KEYS = {
    1: b'Client1MasterKey', # 16 bytes
    2: b'Client2MasterKey',
    3: b'Client3MasterKey',
}
# Ensure keys are exactly 16 bytes
for cid in CLIENT_KEYS:
    CLIENT_KEYS[cid] = CLIENT_KEYS[cid].ljust(16, b'\0')[:16]

class Server:
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        # Aggregation Storage: Round -> Sum
        self.aggregation_data = defaultdict(int)
        self.lock = threading.Lock()

    def start(self):
        self.sock.bind((self.host, self.port))
        self.sock.listen(5)
        print(f"[*] Server listening on {self.host}:{self.port}")
        
        try:
            while True:
                client_sock, addr = self.sock.accept()
                print(f"[*] Accepted connection from {addr}")
                client_handler = threading.Thread(
                    target=self.handle_client,
                    args=(client_sock,)
                )
                client_handler.start()
        except KeyboardInterrupt:
            print("\n[*] Shutting down server.")
        finally:
            self.sock.close()

    def handle_client(self, conn):
        client_addr = conn.getpeername()
        state = None
        
        try:
            # First, we don't know who the client is until they send a packet.
            # But we need the master key to decrypt the first packet.
            # The protocol says: "Each client Ci shares a master key Ki".
            # The format has "Client ID".
            # But the Header is inside the HMAC? No.
            # Header: Op(1)|ID(1)|Round(4)|Dir(1)|IV(16)
            # HMAC covers (Header || Ciphertext).
            # The Header IS CLEARTEXT (it has to be, to know which key to use for MAC verif).
            # Wait, prompt says: "Transmit (Header|| Ciphertext || HMAC)"
            # So the Header is visible. We can read Client ID from it.
            
            while True:
                # 1. Read Header first to determine Client ID and Length
                # Actually, TCP is stream.
                # Format: Header(23) | Ciphertext(N) | HMAC(32)
                # We don't know N.
                # But Ciphertext length is implicit? PKCS7 padding...
                # We need length.
                # Standard practice: Send length prefix. But prompt "Message Format" doesn't show length prefix.
                # "The Header... HMAC covers all preceding fields."
                # If there's no length field, we assume 1 packet per read? Or Fixed block size?
                # "Ciphertext (variable)".
                # Without a length prefix, we can't know when the message ends in a TCP stream easily unless:
                # a) We use a separate length header (not in spec).
                # b) We assume 1 recv() gets everything (unreliable).
                # c) We parse expecting a specific structure?
                # Let's add a 4-byte length prefix to the transport layer (not part of MAC).
                # This is standard for TCP implementing record protocols.
                # I will implement Length Prefix Framing.
                
                # Read 4 bytes length
                raw_len = self._recv_exact(conn, 4)
                if not raw_len: break
                msg_len = struct.unpack("!I", raw_len)[0]
                
                packet_data = self._recv_exact(conn, msg_len)
                if not packet_data: break
                
                # Parse Header (without verification yet) to find Client ID
                if len(packet_data) < Protocol.HEADER_SIZE + Protocol.HMAC_SIZE:
                    print(f"[-] {client_addr}: Packet too short")
                    break
                    
                header_bytes = packet_data[:Protocol.HEADER_SIZE]
                # Header structure: >BBI B 16s
                opcode, cid, round_num, direction, iv = struct.unpack(Protocol.HEADER_STRUCT, header_bytes)
                
                # Initialize State if first packet
                if state is None:
                    if cid not in CLIENT_KEYS:
                        print(f"[-] {client_addr}: Unknown Client ID {cid}")
                        break
                    state = ProtocolState(cid, CLIENT_KEYS[cid])
                    print(f"[+] {client_addr}: Initialized state for Client {cid}")

                # 2. Verify and Parse
                # Returns: opcode, plaintext, ciphertext, iv
                op, plaintext, ciphertext, recv_iv = Protocol.parse_and_verify_packet(state, packet_data, expected_direction_c2s=True)
                
                print(f"[*] {client_addr} [Rx]: Round={state.round}, Op={op}, Plaintext={plaintext}")
                
                response_op = None
                response_payload = b""
                
                # 3. Handle Logic
                if op == Opcode.CLIENT_HELLO:
                    # Expected Round 0
                    if state.round != 0:
                      raise ProtocolError("Received HELLO in non-zero round")
                    response_op = Opcode.SERVER_CHALLENGE
                    response_payload = b"ServerChallenge" # Arbitrary
                    
                elif op == Opcode.CLIENT_DATA:
                    # Parse Integer
                    try:
                        val = int(plaintext.decode())
                    except ValueError:
                         # Maybe it's raw bytes?
                         val = int.from_bytes(plaintext, 'big')
                    
                    with self.lock:
                        self.aggregation_data[state.round] += val
                        current_sum = self.aggregation_data[state.round]
                        
                    response_op = Opcode.SERVER_AGGR_RESPONSE
                    response_payload = str(current_sum).encode()
                    
                else:
                    print(f"[-] {client_addr}: Unexpected Opcode {op}")
                    break

                # 4. Construct Response
                resp_packet = Protocol.construct_packet(state, response_op, response_payload, direction_c2s=False)
                
                # Send (with length prefix)
                conn.sendall(struct.pack("!I", len(resp_packet)) + resp_packet)
                print(f"[*] {client_addr} [Tx]: Round={state.round}, Op={response_op}, Payload={response_payload}")

                # 5. Ratchet Keys
                # We need:
                # - C2S Ciphertext (from received packet)
                # - C2S Nonce (IV from received packet)
                # - S2C Data (response payload)
                # - S2C Status (we used Opcode/Status interchangeably? No.)
                # Prompt: "S2C_Mac_R+1 = H(S2C_Mac_R || StatusCode_R)"
                # But Opcode is part of header. Is StatusCode separate?
                # "Server -> Client Key Evolution: ... || AggregatedData_R"
                
                # Let's map:
                # AggregatedData_R -> response_payload
                # StatusCode_R -> response_op (as bytes)
                
                status_bytes = struct.pack("B", response_op) # Opcode as status
                
                state.evolution_step(
                    c2s_ciphertext=ciphertext,
                    c2s_iv=recv_iv,
                    s2c_data=response_payload,
                    s2c_status_code=status_bytes
                )
                
        except ProtocolError as e:
            print(f"[-] {client_addr} Protocol Error: {e}")
            # Try to send KEY_DESYNC_ERROR if state exists and keys are valid (best effort)
            try:
                if state:
                    err_packet = Protocol.construct_packet(state, Opcode.KEY_DESYNC_ERROR, str(e).encode(), direction_c2s=False)
                    conn.sendall(struct.pack("!I", len(err_packet)) + err_packet)
            except:
                pass # Ignore errors during error sending
            # Terminate session
            state.phase = ProtocolPhase.TERMINATED
        except Exception as e:
            print(f"[-] {client_addr} Error: {e}")
            import traceback
            traceback.print_exc()
        finally:
            conn.close()
            print(f"[*] Connection closed for {client_addr}")

    def _recv_exact(self, sock, n):
        data = b''
        while len(data) < n:
            packet = sock.recv(n - len(data))
            if not packet:
                return None
            data += packet
        return data

if __name__ == "__main__":
    server = Server(HOST, PORT)
    server.start()
