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
from qkd.network.classical_channel import ClassicalChannel, attack_config
from qkd.attacks.simulator import AttackSimulator

AUTH_KEY = "TEST_KEY_123"
SESSION_ID = "TEST_SESSION"

class TestClassicalMITM(unittest.TestCase):
    def setUp(self):
        # Reset attack config
        attack_config["classical_mitm"] = False
        
        # Setup mock server and client sockets
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.bind(('127.0.0.1', 0))
        self.server_sock.listen(1)
        self.port = self.server_sock.getsockname()[1]
        
        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        
    def tearDown(self):
        self.client_sock.close()
        self.server_sock.close()

    def test_normal_flow(self):
        """Test that messages pass correctly when MITM is disabled."""
        def server_thread():
            conn, _ = self.server_sock.accept()
            channel = ClassicalChannel(conn, AUTH_KEY, SESSION_ID)
            payload = channel.receive()
            self.assertEqual(payload, {"test": "data"})
            channel.send("ACK")
            conn.close()

        t = threading.Thread(target=server_thread)
        t.start()
        
        self.client_sock.connect(('127.0.0.1', self.port))
        channel = ClassicalChannel(self.client_sock, AUTH_KEY, SESSION_ID)
        channel.send({"test": "data"})
        response = channel.receive()
        self.assertEqual(response, "ACK")
        t.join()

    def test_mitm_enabled_detection(self):
        """Test that MITM is detected and session terminated when enabled."""
        attack_config["classical_mitm"] = True
        
        def server_thread():
            conn, _ = self.server_sock.accept()
            channel = ClassicalChannel(conn, AUTH_KEY, SESSION_ID)
            # This should raise ValueError due to HMAC mismatch
            with self.assertRaises(ValueError) as cm:
                channel.receive()
            self.assertIn("HMAC verification failed", str(cm.exception))
            conn.close()

        t = threading.Thread(target=server_thread)
        t.start()
        
        self.client_sock.connect(('127.0.0.1', self.port))
        channel = ClassicalChannel(self.client_sock, AUTH_KEY, SESSION_ID)
        # We send a payload that AttackSimulator can modify (e.g., a list of bits)
        channel.send([0] * 50) 
        
        t.join()
        attack_config["classical_mitm"] = False # Reset

    def test_authentication_layer_direct(self):
        """Test the AuthenticationLayer logic directly."""
        auth = AuthenticationLayer(AUTH_KEY)
        msg = auth.create_message(SESSION_ID, "secret")
        self.assertTrue(auth.verify_message(msg, SESSION_ID))
        
        # Tamper with payload
        msg["payload"] = "tampered"
        with self.assertRaises(ValueError):
            auth.verify_message(msg, SESSION_ID)

if __name__ == "__main__":
    unittest.main()
