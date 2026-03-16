import unittest
import base64
import os
import sys

# Add project root and src to path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(project_root)
sys.path.append(os.path.join(project_root, 'src'))

from qkd.core.sender import SecureSender
from qkd.core.receiver import SecureReceiver
from qkd.attacks.simulator import AttackSimulator
from qkd.security.secure_channel import SecureChannel
from qkd.core.state import SessionState

class TestGCMTampering(unittest.TestCase):
    def setUp(self):
        self.sender = SecureSender()
        self.receiver = SecureReceiver()
        
        # Manually set a shared key for testing (skip QKD for speed)
        self.test_key = os.urandom(16)
        self.sender._aes_key = self.test_key
        self.sender._secure_channel = SecureChannel(self.test_key)
        self.sender._session_status = "Secure"
        self.sender.state = SessionState.SECURE_CHANNEL
        
        self.receiver._aes_key = self.test_key
        self.receiver._secure_channel = SecureChannel(self.test_key)
        self.receiver._session_status = "Secure"
        self.receiver.state = SessionState.SECURE_CHANNEL

    def test_normal_encryption_decryption(self):
        """Verify that encryption and decryption work normally when untampered."""
        message = "Hello, this is a secure message."
        
        # 1. Encrypt at Sender
        msg_dict = self.sender.encrypt_message(message)
        
        # 2. Decrypt at Receiver
        decrypted = self.receiver.decrypt_message(msg_dict)
        
        self.assertEqual(message, decrypted)
        print("[PASS] Normal encryption/decryption successful.")

    def test_ciphertext_tampering_detection(self):
        """Verify that modifying the ciphertext triggers an error."""
        message = "Intercepted message!"
        
        # 1. Encrypt
        msg_dict = self.sender.encrypt_message(message)
        
        # 2. Tamper using AttackSimulator
        tampered_dict = AttackSimulator.tamper_ciphertext(msg_dict)
        
        # 3. Attempt Decryption - should raise ValueError
        with self.assertRaisesRegex(ValueError, "Ciphertext tampering detected"):
            self.receiver.decrypt_message(tampered_dict)
        
        print("[PASS] Tamper detection successful: ValueError raised.")

    def test_nonce_uniqueness(self):
        """Verify that nonces are unique for different messages."""
        message1 = "Message 1"
        message2 = "Message 2"
        
        dict1 = self.sender.encrypt_message(message1)
        dict2 = self.sender.encrypt_message(message2)
        
        self.assertNotEqual(dict1['nonce'], dict2['nonce'])
        print("[PASS] Nonce uniqueness verified.")


if __name__ == '__main__':
    unittest.main()
