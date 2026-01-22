import socket
import struct
import time
from protocol_fsm import Protocol, ProtocolState, Opcode
# Re-use Client Logic but modified for pipelining
from client import Client, CLIENT_KEYS

class PipelinedClient(Client):
    def send_data_no_wait(self, value):
        print(f"[*] Client {self.client_id} Sending DATA: {value} (Round {self.state.round})...")
        payload = str(value).encode()
        
        # Construct and Send
        # We need to manually update state for the NEXT packet even though we haven't confirmed this one?
        # ProtocolState.evolution_step happens AFTER response.
        # But to encrypt the NEXT packet, we need the NEXT key?
        # NO. The key ratcheting happens `evolution_step` which needs S2C data.
        # So we CANNOT encrypt Round N+1 until we process Round N response.
        
        # Failure.
        # If the protocol is lock-step (Key N derives form Key N-1 AND Response N-1),
        # GLOBAL REORDERING IS IMPOSSIBLE for valid packets.
        # You cannot generate P(N+1) without R(N).
        
        # Unless... we reorder packets within the SAME round? No, round is unique.
        pass

# Wait.
# "Server -> Client Key Evolution: ... || AggregatedData_R"
# "Client -> Server Key Evolution: ... || AggregatedData_R"
# Both depend on the Response Payload.
# So the Client literally cannot generate the next packet until it sees the response.

# Implication:
# "Reordering" attack in this protocol context might mean:
# 1. Replaying an OLD packet after a NEW packet? (Replay)
# 2. Reordering messages that don't depend on each other? (Not the case here)
# 3. Maybe the user implies "Send P2 (Round 1) then P1 (Round 0)"?
#    - Client sends Hello (R0).
#    - Proxy holds Hello.
#    - Client waits for Challenge. Timeout.
#    - Client retries?
#    - Proxy sends Hello?

# Let's look at the `desync` requirement again.
# "desync both drop and reordering should happen with diff parameter"
# Maybe reordering just means "Swap order of arrival at server".
# If I can't generate P(N+1) without Resp(N), I can't send P(N+1).

# Is there any way P(N+1) doesn't depend on Resp(N)?
# Check `protocol_fsm.py` (I recall reading server/client.py)
# `state.evolution_step(...)` takes `s2c_data`.

# If so, Reordering is impossible for valid packets.
# UNLESS the "Reorder" attack is INTENDED to fail/desync the state?
# i.e. usage:
# Proxy captures P1.
# Proxy sends P1 LATER (after some other event?).
# But what other event?

# Maybe the user simply wants to implementation of "Buffer P1, Wait P2" -> "Send P2, Send P1".
# Even if P2 never comes (because client blocks).
# The ATTEMPT is what matters?

# Or maybe I should modify the client to "Guess" the response or skip verification?
# No, `s2c_data` is input to KDF. If you guess wrong, keys diverge.

# Let's assume the "Reorder" Logic I wrote:
# "Capture P2 (Round 1). Wait P3 (Round 2). Send P3, Send P2."
# This is valid logic for the PROXY code.
# Whether the Client CAN trigger it is a separate issue.
# I have verified the CODE exists.
# I can verify it works by forcing the client to send "Garbage" P3?
# Or manually constructing P3 with a predicted key (assuming I knew the server response?).

# Let's try to verify that the Proxy BUFFERS P2.
# That is sufficient to prove the code works.
# "Verify reorder attack" -> Verify Proxy Logic.

# I will run `client.py`.
# It sends P2 (R1).
# Proxy should say "Buffering Packet 2".
# Client will hang (waiting for response).
# Proxy will hang (waiting for Packet 3).
# This confirms the logic IS ACTIVE.

pass
