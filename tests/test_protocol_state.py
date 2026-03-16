import unittest
import os
import sys

# Add project root and src to path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(project_root)
sys.path.append(os.path.join(project_root, 'src'))

from qkd.core.sender import SecureSender
from qkd.core.receiver import SecureReceiver
from qkd.core.state import SessionState, ProtocolViolation
from qkd.security.secure_channel import SecureChannel

class TestProtocolState(unittest.TestCase):
    def setUp(self):
        self.sender = SecureSender()
        self.receiver = SecureReceiver()

    def test_normal_flow_states(self):
        """Verify states progress correctly in a normal flow."""
        self.assertEqual(self.sender.state, SessionState.INIT)
        self.assertEqual(self.receiver.state, SessionState.INIT)

        # Step 1: Alice prepares qubits
        qubits = self.sender.prepare_qubits(num_qubits=100)
        self.assertEqual(self.sender.state, SessionState.QKD_EXCHANGE)

        # Step 2: Bob processes qubits
        bob_bases = self.receiver.process_qubits(qubits)
        self.assertEqual(self.receiver.state, SessionState.QKD_EXCHANGE)

        # Step 3: Alice sifts and reveals bases
        alice_bases = self.sender.sift_and_establish_key(bob_bases)
        self.assertEqual(self.sender.state, SessionState.SECURE_CHANNEL)

        # Step 4: Bob sifts and establishes key
        self.receiver.sift_and_establish_key(alice_bases)
        self.assertEqual(self.receiver.state, SessionState.SECURE_CHANNEL)

        # Step 5: Secure messaging
        msg = self.sender.encrypt_message("Hello Bob")
        plaintext = self.receiver.decrypt_message(msg)
        self.assertEqual(plaintext, "Hello Bob")

    def test_encrypted_message_before_handshake(self):
        """Verify that sending an encrypted message before handshake completion fails."""
        msg_dict = {
            "ciphertext": "some_hex",
            "nonce": "some_nonce"
        }
        
        with self.assertRaises(ProtocolViolation):
            self.receiver.decrypt_message(msg_dict)
        
        self.assertEqual(self.receiver.state, SessionState.TERMINATED)

    def test_duplicate_basis_reveal(self):
        """Verify that sending basis reveal twice triggers a violation."""
        qubits = self.sender.prepare_qubits(100)
        bob_bases = self.receiver.process_qubits(qubits)
        alice_bases = self.sender.sift_and_establish_key(bob_bases)
        
        # Bob receives Alice's bases (First time OK)
        self.receiver.sift_and_establish_key(alice_bases)
        self.assertEqual(self.receiver.state, SessionState.SECURE_CHANNEL)
        
        # Bob receives Alice's bases AGAIN (Duplicate stage)
        with self.assertRaises(ProtocolViolation):
            self.receiver.sift_and_establish_key(alice_bases)
            
        self.assertEqual(self.receiver.state, SessionState.TERMINATED)

    def test_qubits_after_key_established(self):
        """Verify that sending qubits after key is established is rejected."""
        qubits = self.sender.prepare_qubits(100)
        bob_bases = self.receiver.process_qubits(qubits)
        alice_bases = self.sender.sift_and_establish_key(bob_bases)
        self.receiver.sift_and_establish_key(alice_bases)
        
        # Now Secure
        self.assertEqual(self.receiver.state, SessionState.SECURE_CHANNEL)
        
        # Re-sending qubits should fail
        with self.assertRaises(ProtocolViolation):
            self.receiver.process_qubits(qubits)
            
        self.assertEqual(self.receiver.state, SessionState.TERMINATED)

    def test_termination_clears_keys(self):
        """Verify that termination wipes the AES key."""
        qubits = self.sender.prepare_qubits(100)
        bob_bases = self.receiver.process_qubits(qubits)
        alice_bases = self.sender.sift_and_establish_key(bob_bases)
        self.receiver.sift_and_establish_key(alice_bases)
        
        self.assertIsNotNone(self.receiver._aes_key)
        
        # Force a violation
        try:
            self.receiver.process_qubits(qubits)
        except ProtocolViolation:
            pass
            
        self.assertEqual(self.receiver.state, SessionState.TERMINATED)
        self.assertIsNone(self.receiver._aes_key)
        self.assertIsNone(self.receiver._secure_channel)

if __name__ == "__main__":
    unittest.main()
