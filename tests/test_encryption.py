import os
import sys
import base64
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import padding
except ImportError:
    print("Error: 'cryptography' library not found.")
    print("Please install it using: pip install cryptography")
    exit(1)

# Add src to path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(os.path.join(project_root, 'src'))

from qkd.core.sender import perform_qkd, SecureSender
from qkd.core.receiver import SecureReceiver
from qkd.security.secure_channel import SecureChannel
from qkd.core.state import SessionState

def encrypt_message(key, plaintext):
    """Encrypts a plaintext message using AES-128-GCM via SecureSender."""
    sender = SecureSender()
    sender._aes_key = key
    sender._secure_channel = SecureChannel(key)
    sender._session_status = "Secure"
    sender.state = SessionState.SECURE_CHANNEL # Bypass handshake for test
    return sender.encrypt_message(plaintext.decode())

def decrypt_message(key, msg_dict):
    """Decrypts a message dictionary using AES-128-GCM via SecureReceiver."""
    receiver = SecureReceiver()
    receiver._aes_key = key
    receiver._secure_channel = SecureChannel(key)
    receiver._session_status = "Secure"
    receiver.state = SessionState.SECURE_CHANNEL # Bypass handshake for test
    return receiver.decrypt_message(msg_dict)


if __name__ == "__main__":
    print("--- QKD-AES Encryption Test ---\n")
    
    # 1. Get key from QKD simulation
    print("Step 1: Performing BB84 QKD to generate AES key...")
    # Using 500 qubits to ensure we have enough sifted bits for a 128-bit key
    aes_key = perform_qkd(num_qubits=500, eve_enabled=False)
    
    if aes_key:
        print(f"AES-128 Key successfully established: {aes_key.hex()}")
        
        # 2. Encrypt a sample message
        message = "This is a secret message protected by Quantum Key Distribution!"
        print(f"\nOriginal Message: {message}")
        
        # Convert string to bytes for encryption
        encrypted_dict = encrypt_message(aes_key, message.encode())
        
        print("\n--- Encryption Results ---")
        print(f"Ciphertext (Hex): {encrypted_dict['ciphertext']}")
        print(f"Nonce (Hex): {encrypted_dict['nonce']}")
        
        # 3. Decrypt to verify it works
        print("\nStep 3: Decrypting to verify results...")
        decrypted = decrypt_message(aes_key, encrypted_dict)
        print(f"Decrypted Message: {decrypted}")
        
        if message == decrypted:
            print("\nVERIFICATION SUCCESS: Original message matches decrypted message!")
        else:
            print("\nVERIFICATION FAILED: Decrypted message does not match.")
    else:
        print("\nFAILED: QKD session was insecure. No key could be established.")
