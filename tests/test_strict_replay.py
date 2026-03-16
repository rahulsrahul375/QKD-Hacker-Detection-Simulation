import unittest
import os
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Add project root and src to path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(project_root)
sys.path.append(os.path.join(project_root, 'src'))

from qkd.security.secure_channel import SecureChannel, ReplayAttackDetected
from qkd.core.receiver import SecureReceiver
from qkd.core.sender import SecureSender
from qkd.core.state import SessionState

class TestStrictReplay(unittest.TestCase):
    def setUp(self):
        self.aes_key = os.urandom(16)
        self.secure_channel = SecureChannel(self.aes_key)

    def test_nonce_tracking(self):
        """Verify that nonces are tracked and replayed nonces are detected BEFORE decryption."""
        plaintext = "Secret message"
        msg_dict = self.secure_channel.encrypt(plaintext)
        
        # First decryption should succeed
        decrypted = self.secure_channel.decrypt(msg_dict)
        self.assertEqual(decrypted, plaintext)
        
        # Second decryption with same msg_dict should fail IMMEDIATELY
        with self.assertRaises(ReplayAttackDetected):
            self.secure_channel.decrypt(msg_dict)
            
    def test_session_integration_receiver(self):
        """Verify SecureReceiver uses strict replay enforcement."""
        receiver = SecureReceiver()
        # Mock key establishment
        receiver._aes_key = self.aes_key
        receiver._secure_channel = SecureChannel(self.aes_key)
        receiver._session_status = "Secure"
        receiver.state = SessionState.SECURE_CHANNEL
        
        plaintext = "Hello Bob"
        msg_dict = SecureChannel(self.aes_key).encrypt(plaintext)
        
        # First message OK
        self.assertEqual(receiver.decrypt_message(msg_dict), plaintext)
        
        # Replayed message fails
        with self.assertRaises(ReplayAttackDetected):
            receiver.decrypt_message(msg_dict)

    def test_session_integration_sender(self):
        """Verify SecureSender uses strict replay enforcement for decryption too."""
        sender = SecureSender()
        # Mock key establishment
        sender._aes_key = self.aes_key
        sender._secure_channel = SecureChannel(self.aes_key)
        sender._session_status = "Secure"
        sender.state = SessionState.SECURE_CHANNEL
        
        plaintext = "Hello Alice"
        msg_dict = SecureChannel(self.aes_key).encrypt(plaintext)
        
        # First message OK
        self.assertEqual(sender.decrypt_message(msg_dict), plaintext)
        
        # Replayed message fails
        with self.assertRaises(ReplayAttackDetected):
            sender.decrypt_message(msg_dict)

    def test_new_session_clears_nonces(self):
        """Verify that a new session (re-establishing key) resets nonce tracking."""
        receiver = SecureReceiver()
        
        # Session 1
        receiver.state = SessionState.QKD_EXCHANGE
        receiver._bob_bits_measured = [1] * 128
        receiver._bob_bases = [0] * 128
        receiver.sift_and_establish_key([0] * 128)
        
        msg_dict = receiver._secure_channel.encrypt("Message 1")
        receiver.decrypt_message(msg_dict)
        
        # Session 2 (New Key)
        receiver.state = SessionState.QKD_EXCHANGE
        receiver._bob_bits_measured = [0] * 128
        receiver._bob_bases = [1] * 128
        receiver.sift_and_establish_key([1] * 128)
        
        # The same nonce from Session 1 should theoretically be ALLOWED in Session 2 
        # (though in practice AES-GCM nonces are random and unlikely to collide).
        # More importantly, the used_message_nonces set should be empty.
        self.assertEqual(len(receiver._secure_channel.used_message_nonces), 0)

if __name__ == "__main__":
    unittest.main()
