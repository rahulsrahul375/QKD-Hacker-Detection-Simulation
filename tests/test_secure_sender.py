import random
import json
import sys, os
# Add src to path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(os.path.join(project_root, 'src'))

from qkd.core.sender import SecureSender, generate_bits, generate_bases, simulate_transmission
from qkd.core.state import SessionState, ProtocolViolation

def test_encryption_fails_initially():
    sender = SecureSender()
    try:
        sender.encrypt_message("Hello")
        assert False, "Should have raised ProtocolViolation"
    except (ProtocolViolation, PermissionError):
        print("Success: Encryption blocked for Inactive session (State Violation).")

def test_secure_session_encryption():
    print("\n--- Test: Secure Session ---")
    sender = SecureSender(enable_quantum_attack=False)
    
    # Simulate Alice's side
    alice_bits = sender.prepare_qubits(num_qubits=500)
    alice_bases = sender._alice_bases
    
    # Simulate transmission and Bob's measurement
    bob_bits_measured, bob_bases = simulate_transmission(alice_bits, alice_bases, eve_enabled=False)
    
    # Alice completes handshake with Bob's data
    # Note: In this version of SecureSender, sift_and_establish_key only takes bob_bases
    alice_bases_returned = sender.sift_and_establish_key(bob_bases)
    
    assert alice_bases_returned is not None
    assert sender._session_status == "Secure"
    
    message = "Secret message"
    msg_dict = sender.encrypt_message(message)
    assert isinstance(msg_dict, dict)
    assert "ciphertext" in msg_dict
    assert "nonce" in msg_dict
    
    decrypted = sender.decrypt_message(msg_dict)
    assert decrypted == message
    print(f"Success: Encryption/Decryption works. QBER: {sender._qber:.2f}%")


def test_attack_detection_blocks_encryption():
    print("\n--- Test: Attack Detection ---")
    sender = SecureSender(enable_quantum_attack=True)
    
    # Simulate Alice's side
    alice_bits = sender.prepare_qubits(num_qubits=500)
    alice_bases = sender._alice_bases
    
    # Simulate transmission with Eve (Interfering)
    bob_bits_measured, bob_bases = simulate_transmission(alice_bits, alice_bases, eve_enabled=True)
    
    # Alice completes handshake
    alice_bases_returned = sender.sift_and_establish_key(bob_bases)
    
    assert alice_bases_returned is None
    assert sender._session_status == "Hacker Detected"
    
    try:
        sender.encrypt_message("Hello")
        assert False, "Should have raised ProtocolViolation"
    except (ProtocolViolation, PermissionError):
        print(f"Success: Encryption blocked when hacker detected. QBER: {sender._qber:.2f}%")

if __name__ == "__main__":
    print("Running SecureSender Tests...")
    test_encryption_fails_initially()
    test_secure_session_encryption()
    test_attack_detection_blocks_encryption()
    print("\nAll SecureSender tests completed.")
