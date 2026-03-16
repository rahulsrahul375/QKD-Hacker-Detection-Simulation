import logging
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger(__name__)

class ReplayAttackDetected(Exception):
    """Exception raised when a replay attack is detected on the encrypted channel."""
    pass

class SecureChannel:
    def __init__(self, aes_key: bytes):
        self.aes_key = aes_key
        self.aesgcm = AESGCM(aes_key)
        self.used_message_nonces = set()

    def encrypt(self, plaintext: str) -> dict:
        """
        Encrypts plaintext using AES-128-GCM and generates a unique nonce.
        """
        nonce = os.urandom(12)
        ciphertext_with_tag = self.aesgcm.encrypt(nonce, plaintext.encode(), None)
        
        return {
            "ciphertext": ciphertext_with_tag.hex(),
            "nonce": nonce.hex()
        }

    def decrypt(self, msg_dict: dict) -> str:
        """
        Decrypts a message dictionary using AES-128-GCM with strict replay enforcement.
        NONCE uniqueness is checked BEFORE decryption.
        """
        nonce_hex = msg_dict.get("nonce")
        if not nonce_hex:
            raise ValueError("Message missing nonce")

        # 1. Extract nonce from received packet
        nonce_bytes = bytes.fromhex(nonce_hex)

        # 2. Strict enforcement: check if nonce has been used before decryption
        if nonce_hex in self.used_message_nonces:
            raise ReplayAttackDetected("Encrypted message nonce reused")

        # 3. If nonce not seen: record it
        self.used_message_nonces.add(nonce_hex)

        # 4. Proceed with AES-GCM decryption
        try:
            ciphertext = bytes.fromhex(msg_dict["ciphertext"])
            plaintext = self.aesgcm.decrypt(nonce_bytes, ciphertext, None)
            return plaintext.decode()
        except Exception as e:
            # Re-raise as ValueError for tampering detection
            raise ValueError(f"Ciphertext tampering detected: {e}")
