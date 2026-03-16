import random
import logging
import os
import json
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from qkd.security.secure_channel import SecureChannel, ReplayAttackDetected
from qkd.core.state import SessionState, ProtocolViolation

# Module validation
try:
    import json
    import cryptography
except ImportError as e:
    raise RuntimeError(f"Required module missing: {e}")

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger(__name__)

def generate_bits(n):
    """Generates a list of n random bits."""
    return [random.randint(0, 1) for _ in range(n)]

def generate_bases(n):
    """Generates a list of n random bases (0 for Rectilinear, 1 for Diagonal)."""
    return [random.randint(0, 1) for _ in range(n)]

def simulate_transmission(bits, alice_bases, eve_enabled=False):
    """
    Simulates the transmission of qubits from Alice to Bob.
    Includes optional intercept-resend attack by Eve.
    """
    n = len(bits)
    bob_bases = generate_bases(n)
    bob_measured_bits = []

    for i in range(n):
        bit = bits[i]
        alice_basis = alice_bases[i]
        
        # Eve's Intercept-Resend Attack
        if eve_enabled:
            eve_basis = random.randint(0, 1)
            # Eve measures Alice's qubit
            if eve_basis == alice_basis:
                eve_measured_bit = bit
            else:
                eve_measured_bit = random.randint(0, 1)
            
            # Eve resends a qubit to Bob in her measurement basis
            current_bit = eve_measured_bit
            current_basis = eve_basis
        else:
            current_bit = bit
            current_basis = alice_basis

    	# Bob measures the qubit
        if bob_bases[i] == current_basis:
            bob_measured_bits.append(current_bit)
        else:
            bob_measured_bits.append(random.randint(0, 1))

    return bob_measured_bits, bob_bases

def compare_bases(alice_bases, bob_bases):
    """Returns indices where Alice and Bob used the same basis."""
    return [i for i in range(len(alice_bases)) if alice_bases[i] == bob_bases[i]]

def calculate_qber(alice_bits, bob_bits, matching_indices):
    """Calculates the Quantum Bit Error Rate (QBER)."""
    if not matching_indices:
        return 0.0
    
    errors = 0
    for idx in matching_indices:
        if alice_bits[idx] != bob_bits[idx] :
            errors += 1
    
    return (errors / len(matching_indices)) * 100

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

def perform_qkd(num_qubits=100, eve_enabled=False):
    """Orchestrates the BB84 protocol."""
    alice_bits = generate_bits(num_qubits)
    alice_bases = generate_bases(num_qubits)
    bob_bits, bob_bases = simulate_transmission(alice_bits, alice_bases, eve_enabled)
    matching_indices = compare_bases(alice_bases, bob_bases)
    qber = calculate_qber(alice_bits, bob_bits, matching_indices)
    if qber > 20:
        return None
    else:
        final_key_bits = [alice_bits[i] for i in matching_indices]
        return generate_aes_key(final_key_bits)

import base64

class SecureSender:
    def __init__(self, enable_quantum_attack=False):
        self.enable_quantum_attack = enable_quantum_attack
        self._aes_key = None
        self._qber = 0.0
        self._alice_bases = None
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

    def prepare_qubits(self, num_qubits=500):
        """Prepares Alice's bits and bases."""
        if self.state != SessionState.INIT:
            logger.error(f"[ALERT] Duplicate QKD_EXCHANGE or invalid state: {self.state.name}")
            self.terminate_session()
            raise ProtocolViolation("QKD exchange attempted in invalid state.")

        self._transition(SessionState.QKD_EXCHANGE)
        self._alice_bits = generate_bits(num_qubits)
        self._alice_bases = generate_bases(num_qubits)
        return self._alice_bits

    def sift_and_establish_key(self, bob_bases):
        """Sifts keys and establishes AES key. Simulates attack detection."""
        if self.enable_quantum_attack:
            self._session_status = "Hacker Detected"
            self._aes_key = None
            self.terminate_session()
            return None # Signal failure
            
        if self.state != SessionState.QKD_EXCHANGE:
            logger.error(f"[ALERT] Basis reveal in invalid state: {self.state.name}")
            self.terminate_session()
            raise ProtocolViolation("Basis reveal out of sequence.")

        self._transition(SessionState.BASIS_REVEAL)
        self._transition(SessionState.SIFTING)

        matching_indices = compare_bases(self._alice_bases, bob_bases)
        final_key_bits = [self._alice_bits[i] for i in matching_indices]
        self._aes_key = generate_aes_key(final_key_bits)
        self._secure_channel = SecureChannel(self._aes_key)
        self._session_status = "Secure"
        self._transition(SessionState.KEY_ESTABLISHED)
        self._transition(SessionState.SECURE_CHANNEL)
        return self._alice_bases

    def encrypt_message(self, plaintext):
        """
        Encrypts plaintext using the integrated SecureChannel.
        Returns a dictionary with ciphertext and nonce as hex strings.
        """
        if self.state != SessionState.SECURE_CHANNEL:
            logger.error(f"[ALERT] Encryption attempted in state: {self.state.name}")
            self.terminate_session()
            raise ProtocolViolation("Encryption before secure channel established.")

        if self._session_status != "Secure" or self._secure_channel is None:
            raise PermissionError("No secure session.")
        
        return self._secure_channel.encrypt(plaintext)

    def decrypt_message(self, msg_dict):
        """
        Decrypts a message dictionary using the integrated SecureChannel.
        Strict nonce enforcement is handled inside SecureChannel.decrypt().
        """
        if self.state != SessionState.SECURE_CHANNEL:
            logger.error(f"[ALERT] Decryption attempted in state: {self.state.name}")
            self.terminate_session()
            raise ProtocolViolation("Decryption before secure channel established.")

        if self._session_status != "Secure" or self._secure_channel is None:
            raise PermissionError("No secure session.")
            
        try:
            return self._secure_channel.decrypt(msg_dict)
        except (ReplayAttackDetected, ValueError) as e:
            logger.error(f"[ALERT] Decryption failed, terminating session: {e}")
            self.terminate_session()
            raise

