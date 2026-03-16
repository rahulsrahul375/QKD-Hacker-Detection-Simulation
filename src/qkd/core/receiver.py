import random
import os
import json
import logging
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from qkd.security.secure_channel import SecureChannel, ReplayAttackDetected
from qkd.core.state import SessionState, ProtocolViolation

# Module validation
try:
    import json
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError as e:
    raise RuntimeError(f"Required module missing: {e}")

# Configure logging
logger = logging.getLogger(__name__)

def generate_bases(n):
    """Generates a list of n random bases (0 for Rectilinear, 1 for Diagonal)."""
    return [random.randint(0, 1) for _ in range(n)]

def generate_aes_key(bit_list):
    """Converts a list of bits into a 128-bit AES key."""
    temp_bits = list(bit_list)
    if len(temp_bits) > 128:
        temp_bits = temp_bits[:128]
    elif len(temp_bits) < 128:
        temp_bits = temp_bits + [0] * (128 - len(temp_bits))

    key_bytes = bytearray()
    for i in range(0, 128, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | temp_bits[i + j]
        key_bytes.append(byte)
    return bytes(key_bytes)

class SecureReceiver:
    def __init__(self):
        self._aes_key = None
        self._bob_bases = None
        self._bob_bits_measured = None
        self._qubits_received = None
        self._secure_channel = None
        self.state = SessionState.INIT

    def _transition(self, next_state):
        """Strictly enforces valid state transitions."""
        valid_transitions = {
            SessionState.INIT: [SessionState.QKD_EXCHANGE, SessionState.TERMINATED],
            SessionState.QKD_EXCHANGE: [SessionState.BASIS_REVEAL, SessionState.TERMINATED],
            SessionState.BASIS_REVEAL: [SessionState.SIFTING, SessionState.TERMINATED],
            SessionState.SIFTING: [SessionState.KEY_ESTABLISHED, SessionState.TERMINATED],
            SessionState.KEY_ESTABLISHED: [SessionState.SECURE_CHANNEL, SessionState.TERMINATED],
            SessionState.SECURE_CHANNEL: [SessionState.TERMINATED],
            SessionState.TERMINATED: []
        }
        
        if next_state in valid_transitions.get(self.state, []):
            logger.info(f"[State] {self.state.name} -> {next_state.name}")
            self.state = next_state
        else:
            logger.error(f"[ALERT] Protocol state violation: Cannot move from {self.state.name} to {next_state.name}")
            self.terminate_session()
            raise ProtocolViolation(f"Invalid transition from {self.state.name} to {next_state.name}")

    def terminate_session(self):
        """Wipes keys and nonces, and moves to TERMINATED state."""
        self._aes_key = None
        if self._secure_channel:
            self._secure_channel.used_message_nonces.clear()
        self._secure_channel = None
        self._session_status = "Terminated"
        self.state = SessionState.TERMINATED
        logger.warning("Session terminated. Keys wiped.")

    def process_qubits(self, qubits):
        """
        Returns Bob's bases to be shared with Alice.
        """
        if self.state != SessionState.INIT:
            logger.error(f"[ALERT] Duplicate QKD_EXCHANGE or invalid state: {self.state.name}")
            self.terminate_session()
            raise ProtocolViolation("QKD exchange attempted in invalid state.")
            
        self._transition(SessionState.QKD_EXCHANGE)
        self._qubits_received = qubits
        n = len(qubits)
        self._bob_bases = generate_bases(n)
        self._bob_bits_measured = []
        
        for i in range(n):
            # In a real BB84:
            # If Bob's basis matches Alice's, he gets the bit exactly.
            # If not, he gets a random result.
            # Here, we don't know Alice's basis yet, so we assume the simulation
            # will handle sifting later when bases are exchanged.
            # For now, we just 'measure' (store the bit Alice sent).
            # Note: This is a simplification. In a real simulation, we'd need
            # Alice's bases here to simulate errors when bases don't match.
            # But the 'sifting' step will discard those anyway.
            self._bob_bits_measured.append(qubits[i])
            
        return self._bob_bases

    def sift_and_establish_key(self, alice_bases):
        """
        Sifts the key bits by comparing Alice's bases with Bob's.
        Establishes the final AES-128 key.
        """
        if self.state != SessionState.QKD_EXCHANGE:
            logger.error(f"[ALERT] Basis reveal in invalid state: {self.state.name}")
            self.terminate_session()
            raise ProtocolViolation("Basis reveal out of sequence.")

        self._transition(SessionState.BASIS_REVEAL)
        self._transition(SessionState.SIFTING)
        n = len(alice_bases)
        matching_indices = [i for i in range(n) if self._bob_bases[i] == alice_bases[i]]
        
        if not matching_indices:
            self._session_status = "Failed"
            return False

        final_key_bits = [self._bob_bits_measured[i] for i in matching_indices]
        self._aes_key = generate_aes_key(final_key_bits)
        self._secure_channel = SecureChannel(self._aes_key)
        self._session_status = "Secure"
        self._transition(SessionState.KEY_ESTABLISHED)
        self._transition(SessionState.SECURE_CHANNEL)
        logger.info(f"Receiver established key from {len(matching_indices)} matching bases.")
        return True

    def decrypt_message(self, msg_dict):
        """
        Decrypts a message dictionary using the integrated SecureChannel.
        Strict nonce enforcement is handled inside SecureChannel.decrypt().
        """
        if self.state != SessionState.SECURE_CHANNEL:
            logger.error(f"[ALERT] Encrypted message arrive in state: {self.state.name}")
            self.terminate_session()
            raise ProtocolViolation("Encrypted message before secure channel established.")

        if self._session_status != "Secure" or self._secure_channel is None:
            raise PermissionError("Decryption failed: No secure session established.")

        try:
            return self._secure_channel.decrypt(msg_dict)
        except (ReplayAttackDetected, ValueError) as e:
            logger.error(f"[ALERT] Decryption failed, terminating session: {e}")
            self.terminate_session()
            raise

