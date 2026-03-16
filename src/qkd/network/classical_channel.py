import json
import socket
from qkd.security.authentication import AuthenticationLayer
from qkd.attacks.simulator import AttackSimulator

# Mock global config for demonstration if not imported
# In the real GUI, this will be tied to a toggle
attack_config = {
    "classical_mitm": False,
    "replay_enabled": False
}

class ClassicalChannel:
    def __init__(self, sock: socket.socket, auth_key: str, session_id: str):
        self.sock = sock
        self.auth_key = auth_key
        self.session_id = session_id
        self.auth = AuthenticationLayer(auth_key)

    def send(self, payload: any):
        """
        Authenticates and sends a message.
        """
        message = self.auth.create_message(self.session_id, payload)
        
        # Check for attacks
        if attack_config.get("classical_mitm"):
            message = AttackSimulator.perform_mitm(message)
        elif attack_config.get("replay_enabled"):
            message = AttackSimulator.replay(message)
            
        data = json.dumps(message).encode('utf-8')
        self.sock.sendall(data)

    def receive(self, buffer_size: int = 16384) -> any:
        """
        Receives and verifies an authenticated message.
        Returns the payload.
        """
        data = self.sock.recv(buffer_size).decode('utf-8')
        if not data:
            return None
            
        message = json.loads(data)
        
        try:
            self.auth.verify_message(message, self.session_id)
            print("[INFO] Classical message verified")
            print(f"[INFO] Nonce accepted: {message.get('nonce')}")
            return message["payload"]
        except ValueError as e:
            error_msg = str(e)
            print(f"[ERROR] {error_msg}")
            
            if "HMAC" in error_msg:
                print("[ALERT] MITM attack detected")
            elif "Replay" in error_msg:
                print("[ALERT] Replay attack detected")
            elif "timestamp" in error_msg:
                print("[ALERT] Stale message / Timing attack detected")
            elif "Session" in error_msg:
                print("[ALERT] Session hijacked or cross-session replay")
            
            print("[SESSION TERMINATED]")
            raise e
