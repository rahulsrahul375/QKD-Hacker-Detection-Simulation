import random
import json
import os

# Module validation
try:
    import json
except ImportError:
    raise RuntimeError("Required module 'json' not found")

class AttackSimulator:
    stored_message = None

    @staticmethod
    def replay(message: dict) -> dict:
        """
        Simulates a replay attack.
        The first call stores the message.
        Subsequent calls return the stored message.
        """
        if AttackSimulator.stored_message is None:
            print("[INFO] Eve intercepted and stored a message.")
            AttackSimulator.stored_message = message
            return message
        else:
            print("[WARNING] Eve is replaying a stored message!")
            return AttackSimulator.stored_message

    @staticmethod
    def reset():
        """Resets the attacker's stored message."""
        AttackSimulator.stored_message = None

    @staticmethod
    def tamper_ciphertext(msg_dict: dict) -> dict:
        """
        Simulates realistic ciphertext tampering for AES-GCM.
        Modifies bits in the ciphertext while leaving nonce intact.
        (Note: tag is internal to the ciphertext in this implementation).
        """
        print("[WARNING] Eve is tampering with the ciphertext!")
        
        # Make a copy to avoid side effects
        tampered_msg = msg_dict.copy()
        
        # Decode ciphertext (hex), modify it, and re-encode
        try:
            ciphertext_bytes = bytearray(bytes.fromhex(tampered_msg["ciphertext"]))
            
            if len(ciphertext_bytes) > 0:
                # Modify 1-2 random bytes
                num_to_modify = random.randint(1, min(2, len(ciphertext_bytes)))
                indices = random.sample(range(len(ciphertext_bytes)), num_to_modify)
                for idx in indices:
                    ciphertext_bytes[idx] = (ciphertext_bytes[idx] + random.randint(1, 255)) % 256
                
                tampered_msg["ciphertext"] = ciphertext_bytes.hex()
                print(f"[TAMPER] Modified {num_to_modify} byte(s) in ciphertext.")
        except Exception as e:
            print(f"[!] Tampering error: {e}")
        
        return tampered_msg


    @staticmethod
    def perform_mitm(message: dict) -> dict:

        """
        Intercepts and modifies the classical message.
        Flips ~10% of basis bits in the payload.
        The original HMAC is kept, so verification will fail.
        """
        print("[WARNING] Classical channel intercepted by Eve!")
        
        modified_message = message.copy()
        payload = modified_message.get("payload")
        
        def modify_list(new_payload):
            num_to_flip = max(1, len(new_payload) // 10)
            indices = random.sample(range(len(new_payload)), num_to_flip)
            for idx in indices:
                item = new_payload[idx]
                if isinstance(item, int) and item in [0, 1]:
                    new_payload[idx] = 1 - item
                elif isinstance(item, str) and item in ['X', 'Z']:
                    new_payload[idx] = 'Z' if item == 'X' else 'X'
            return num_to_flip

        if isinstance(payload, list):
            new_payload = list(payload)
            num_flipped = modify_list(new_payload)
            modified_message["payload"] = new_payload
            print(f"[MITM] Modified {num_flipped} bits in the list payload.")
            
        elif isinstance(payload, dict):
            # Handle dictionary payload (e.g., {"type": "...", "qubits": [...]})
            new_payload = payload.copy()
            total_flipped = 0
            for key, value in new_payload.items():
                if isinstance(value, list):
                    list_copy = list(value)
                    total_flipped += modify_list(list_copy)
                    new_payload[key] = list_copy
            
            if total_flipped > 0:
                modified_message["payload"] = new_payload
                print(f"[MITM] Modified {total_flipped} total bits across dictionary fields.")
            
        return modified_message
