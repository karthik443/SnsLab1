
from client import Client
import time
import socket

# Force connection to Proxy
try:
    c = Client(1, port=9998)
    c.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.sock.settimeout(3) # Short timeout
    c.sock.connect(('127.0.0.1', 9998))
    print("[Client] Connected to Proxy")
    
    c.run_handshake()
    time.sleep(0.5)
    
    c.send_data(42) # Round 1
    time.sleep(0.5)
    
    c.send_data(43) # Round 2
    
except Exception as e:
    print(f"[Client] Error: {e}")
finally:
    c.close()
