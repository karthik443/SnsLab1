import socket
import threading
import sys
import struct
import argparse

# Configuration
PROXY_HOST = '127.0.0.1'
PROXY_PORT = 9998
REAL_SERVER_HOST = '127.0.0.1'
REAL_SERVER_PORT = 9999

class MITMProxy:
    def __init__(self, mode='normal', desync_type='drop', description="Generic MITM Proxy"):
        self.mode = mode # 'replay', 'modify', 'desync', 'normal'
        self.desync_type = desync_type # 'drop', 'reorder'
        self.description = description
        self.captured_packet = None
        self.packet_count = 0
        self.running = True
        self.packet_buffer = [] # For reordering
        
        # Setup Server (Proxy Listener)
        self.local_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.local_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.local_sock.bind((PROXY_HOST, PROXY_PORT))
        self.local_sock.listen(1)

    def start(self):
        print(f"\n[MITM] Starting Proxy: {self.description}")
        print(f"[MITM] Listening on {PROXY_HOST}:{PROXY_PORT}...")
        
        try:
            while True:
                client_conn, addr = self.local_sock.accept()
                print(f"[MITM] Client connected from {addr}")
                
                # Only connect to the real server AFTER a client connects
                # This ensures attacks/forwarding don't happen without a client
                try:
                    server_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    server_conn.connect((REAL_SERVER_HOST, REAL_SERVER_PORT))
                    print(f"[MITM] Connected to Real Server {REAL_SERVER_HOST}:{REAL_SERVER_PORT}")
                    
                    # Handle this specific client session
                    self.handle_session(client_conn, server_conn)
                    
                except Exception as e:
                    print(f"[MITM] Failed to connect to server: {e}")
                    client_conn.close()
                    
        except KeyboardInterrupt:
            print("\n[MITM] Stopping proxy...")
        finally:
            self.local_sock.close()

    def handle_session(self, client, server):
        # Start Forwarding Threads
        t1 = threading.Thread(target=self.forward_client_to_server, args=(client, server))
        t2 = threading.Thread(target=self.forward_server_to_client, args=(server, client))
        t1.start()
        t2.start()
        
        t1.join()
        t2.join()
        print("[MITM] Session ended.")
        
        # Sockets should already be closed by threads, but ensure it.
        try: client.close()
        except: pass
        try: server.close()
        except: pass

        # Reset per-session state if needed
        self.packet_count = 0
        self.captured_packet = None

    def _recv_packet(self, sock):
        try:
            # Read Length
            len_bytes = sock.recv(4)
            if not len_bytes: return None
            length = struct.unpack("!I", len_bytes)[0]
            # Read Data
            data = b''
            while len(data) < length:
                chunk = sock.recv(length - len(data))
                if not chunk: return None
                data += chunk
            return len_bytes + data # Return full frame
        except:
            return None
    
    def _close_sockets(self, s1, s2):
        try: s1.shutdown(socket.SHUT_RDWR); s1.close()
        except: pass
        try: s2.shutdown(socket.SHUT_RDWR); s2.close()
        except: pass

    def forward_client_to_server(self, client, server):
        try:
            while self.running:
                packet = self._recv_packet(client)
                if not packet: break
                
                # Intercept Logic (C2S)
                self.packet_count += 1
                if len(packet) > 4:
                    pkt_payload = packet[4:] # Strip length
                    print(f"[MITM] C2S Packet {self.packet_count} intercepted. Len={len(pkt_payload)}")
                
                modified_packet = packet 
                send_now = True

                if self.mode == 'replay':
                    if self.packet_count == 1:
                        print("[MITM] Replay Attack: Capturing Round 0 Packet.")
                        self.captured_packet = packet
                    elif self.packet_count == 2:
                        print("[MITM] Replay Attack: INJECTING CAPTURED ROUND 0 PACKET instead of Round 1.")
                        modified_packet = self.captured_packet
                
                elif self.mode == 'modify':
                    if self.packet_count == 2:
                        print("[MITM] Modify Attack: Tampering with Ciphertext byte.")
                        mod = bytearray(packet)
                        if len(mod) > 30:
                            mod[30] ^= 0xFF
                            print("[MITM] Bit flipped.")
                        modified_packet = bytes(mod)
                
                elif self.mode == 'desync':
                    if self.desync_type == 'reorder':
                        # Reordering Strategy (C2S):
                        # Capture Packet 2 (Round 1). Buffer it.
                        # Wait for Packet 3 (Round 2). Send Packet 3.
                        # Then Send Packet 2.
                        if self.packet_count == 2:
                            print("[MITM] Desync (Reorder): Buffering Packet 2 (Round 1).")
                            self.packet_buffer.append(packet)
                            send_now = False
                        elif self.packet_count == 3:
                            print("[MITM] Desync (Reorder): Sending Packet 3 (Round 2) BEFORE Packet 2.")
                            server.sendall(packet) # Send 3
                            if self.packet_buffer:
                                print("[MITM] Desync (Reorder): Now sending buffered Packet 2.")
                                server.sendall(self.packet_buffer.pop(0))
                            send_now = False

                if send_now:
                    server.sendall(modified_packet)
        except Exception as e:
            pass
        finally:
            self._close_sockets(client, server)
            
    def forward_server_to_client(self, server, client):
        try:
            while self.running:
                packet = self._recv_packet(server)
                if not packet: break
                
                # Intercept Logic (S2C)
                # Note: S2C packets happen in response, so counting them matches request flow somewhat
                print(f"[MITM] S2C Packet intercepted.")
                
                send_it = True
                
                if self.mode == 'desync' and self.desync_type == 'drop':
                    # Drop Strategy: Drop Response to Round 1 (Packet 2)
                    # We need a counter for S2C or rely on knowledge that S2C follows C2S.
                    # This thread loops independently. Let's use a separate counter or heuristics.
                    # Or simpler: if we just saw C2S packet 2, the NEXT S2C is the response.
                    # But thread synchronization is tricky.
                    # Let's count S2C packets too.
                    if not hasattr(self, 's2c_count'): self.s2c_count = 0
                    self.s2c_count += 1
                    
                    if self.s2c_count == 2: # Response to Round 1
                         print("[MITM] Desync (Drop): DROPPING S2C Packet (Round 1 Response).")
                         send_it = False
                
                if send_it:
                    client.sendall(packet)
        except Exception as e:
            pass
        finally:
            self._close_sockets(server, client)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='MITM Proxy for SNS Protocol')
    parser.add_argument('--mode', type=str, default='normal', choices=['normal', 'replay', 'modify', 'desync'],
                        help='Attack mode (normal, replay, modify, desync)')
    parser.add_argument('--desync_type', type=str, default='drop', choices=['drop', 'reorder'],
                        help='Type of desync attack (drop, reorder)')
    
    args = parser.parse_args()
    
    proxy = MITMProxy(args.mode, args.desync_type, f"{args.mode.capitalize()} Mode ({args.desync_type})")
    proxy.start()
