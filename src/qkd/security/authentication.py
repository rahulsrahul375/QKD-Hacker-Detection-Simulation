import hmac
import hashlib
import json
import time
import secrets

class AuthenticationLayer:
    def __init__(self, auth_key: str):
        self.auth_key = auth_key.encode('utf-8')
        self.used_nonces = set()
        self.max_time_drift = 5 # seconds

    def reset_session(self):
        """Resets the nonce tracking for a new session."""
        self.used_nonces.clear()

    def create_message(self, session_id: str, payload: any) -> dict:
        """
        Wraps payload into an authenticated message structure.
        """
        message = {
            "session_id": session_id,
            "timestamp": int(time.time()),
            "nonce": secrets.token_hex(8),
            "payload": payload
        }
        
        # Calculate HMAC on the JSON string of the message (excluding hmac field)
        msg_string = json.dumps(message, sort_keys=True)
        h = hmac.new(self.auth_key, msg_string.encode('utf-8'), hashlib.sha256)
        message["hmac"] = h.hexdigest()
        
        return message

    def verify_message(self, message: dict, expected_session_id: str) -> bool:
        """
        Verifies the HMAC, session_id, timestamp, and nonce of an incoming message.
        Raises ValueError if verification fails.
        """
        if "hmac" not in message:
            raise ValueError("Message missing HMAC")
            
        received_hmac = message["hmac"]
        
        # 1. HMAC Verification (Integrity)
        msg_copy = message.copy()
        del msg_copy["hmac"]
        msg_string = json.dumps(msg_copy, sort_keys=True)
        expected_h = hmac.new(self.auth_key, msg_string.encode('utf-8'), hashlib.sha256)
        expected_hmac = expected_h.hexdigest()
        
        if not hmac.compare_digest(received_hmac, expected_hmac):
            raise ValueError("HMAC verification failed: MITM_DETECTED")

        # 2. Session ID Validation
        if message.get("session_id") != expected_session_id:
            raise ValueError(f"Session ID mismatch: Expected {expected_session_id}, got {message.get('session_id')}")

        # 3. Timestamp Validation (Freshness)
        current_time = int(time.time())
        msg_time = message.get("timestamp", 0)
        if abs(current_time - msg_time) > self.max_time_drift:
            raise ValueError(f"Message timestamp expired: Drift {abs(current_time - msg_time)}s > {self.max_time_drift}s")

        # 4. Nonce Verification (Replay Protection)
        nonce = message.get("nonce")
        if nonce in self.used_nonces:
            raise ValueError(f"Replay detected: Nonce {nonce} already used")
        
        # If all checks pass, record the nonce
        self.used_nonces.add(nonce)
        return True
