import sys, os
import unittest
import socket
import threading
import json
import time
# Add project root and src to path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(project_root)
sys.path.append(os.path.join(project_root, 'src'))

from qkd.security.authentication import AuthenticationLayer
from qkd.attacks.simulator import AttackSimulator
from qkd.network.classical_channel import ClassicalChannel, attack_config

class TestReplayAttack(unittest.TestCase):
    def setUp(self):
        self.auth_key = "secret_key"
        self.session_id = "session_123"
        AttackSimulator.reset()
        attack_config["replay_enabled"] = False
        attack_config["classical_mitm"] = False

    def test_normal_flow(self):
        """Verify that messages are accepted when no attack is active."""
        # Mock socket
        class MockSocket:
            def __init__(self):
                self.data = None
            def sendall(self, data):
                self.data = data
            def recv(self, size):
                return self.data

        mock_sock = MockSocket()
        channel = ClassicalChannel(mock_sock, self.auth_key, self.session_id)
        
        payload = {"data": "hello"}
        channel.send(payload)
        
        received_payload = channel.receive()
        self.assertEqual(payload, received_payload)
        print("[TEST] Normal flow passed.")

    def test_replay_detection(self):
        """Verify that a replayed message is detected and rejected."""
        class MockSocket:
            def __init__(self):
                self.messages = []
                self.ptr = 0
            def sendall(self, data):
                self.messages.append(data)
            def recv(self, size):
                # When receiving, we return messages one by one
                if self.ptr < len(self.messages):
                    data = self.messages[self.ptr]
                    self.ptr += 1
                    return data
                return None

        mock_sock = MockSocket()
        channel = ClassicalChannel(mock_sock, self.auth_key, self.session_id)
        
        # Enable Replay Attack
        attack_config["replay_enabled"] = True
        
        # First send: Eve intercepts and stores
        channel.send({"step": 1}) 
        
        # Second send: Eve replays the stored message (step 1) instead of sending the new one (step 2)
        channel.send({"step": 2})

        # Receive first message (should be OK)
        res1 = channel.receive()
        self.assertEqual(res1, {"step": 1})
        
        # Receive second message (should be the replayed step 1, and should fail)
        with self.assertRaises(ValueError) as cm:
            channel.receive()
        
        self.assertIn("Replay detected", str(cm.exception))
        print("[TEST] Replay detection passed.")

    def test_timestamp_validation(self):
        """Verify that old messages are rejected."""
        auth = AuthenticationLayer(self.auth_key)
        
        # Create a message
        msg = auth.create_message(self.session_id, "old data")
        
        # Manually backdate the timestamp by 10 seconds
        msg["timestamp"] -= 10
        
        # Re-sign the message (otherwise HMAC fails first)
        import hmac, hashlib
        msg_copy = msg.copy()
        del msg_copy["hmac"]
        msg_string = json.dumps(msg_copy, sort_keys=True)
        h = hmac.new(self.auth_key.encode(), msg_string.encode(), hashlib.sha256)
        msg["hmac"] = h.hexdigest()
        
        with self.assertRaises(ValueError) as cm:
            auth.verify_message(msg, self.session_id)
        
        self.assertIn("timestamp expired", str(cm.exception))
        print("[TEST] Timestamp validation passed.")

    def test_session_id_validation(self):
        """Verify that messages from different sessions are rejected."""
        auth = AuthenticationLayer(self.auth_key)
        msg = auth.create_message("session_A", "data")
        
        # Try verifying with session_B
        with self.assertRaises(ValueError) as cm:
            auth.verify_message(msg, "session_B")
            
        self.assertIn("Session ID mismatch", str(cm.exception))
        print("[TEST] Session ID validation passed.")

    def test_reset_nonces(self):
        """Verify that resetting the session clears used nonces."""
        auth = AuthenticationLayer(self.auth_key)
        msg = auth.create_message(self.session_id, "data")
        
        # Verify once
        auth.verify_message(msg, self.session_id)
        
        # Verify again (should fail)
        with self.assertRaises(ValueError):
            auth.verify_message(msg, self.session_id)
            
        # Reset session
        auth.reset_session()
        
        # Verify again (should pass now)
        # Note: In a real scenario, the timestamp might expire if we wait too long, 
        # but here it happens instantly.
        auth.verify_message(msg, self.session_id)
        print("[TEST] Reset nonces passed.")

    def test_intra_session_nonce_reuse(self):
        """Verify that reusing a nonce inside the same session is detected."""
        auth = AuthenticationLayer(self.auth_key)
        
        # 1. First message
        msg1 = auth.create_message(self.session_id, "data block 1")
        nonce = msg1["nonce"]
        
        # Verify first message (OK)
        auth.verify_message(msg1, self.session_id)
        
        # 2. Second message with DIFFERENT data but SAME nonce (simulating malicious collision or replay)
        msg2 = auth.create_message(self.session_id, "data block 2")
        msg2["nonce"] = nonce # Force reuse
        
        # Re-sign msg2 so HMAC is valid but nonce is reused
        import hmac, hashlib
        msg2_copy = msg2.copy()
        del msg2_copy["hmac"]
        msg2_string = json.dumps(msg2_copy, sort_keys=True)
        h = hmac.new(self.auth_key.encode(), msg2_string.encode(), hashlib.sha256)
        msg2["hmac"] = h.hexdigest()

        # Should fail due to nonce reuse
        with self.assertRaises(ValueError) as cm:
            auth.verify_message(msg2, self.session_id)
            
        self.assertIn("Replay detected", str(cm.exception))
        print("[TEST] Intra-session nonce reuse detection passed.")

if __name__ == "__main__":
    unittest.main()
