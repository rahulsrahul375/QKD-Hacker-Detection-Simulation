from enum import Enum

class SessionState(Enum):
    INIT = 0
    QKD_EXCHANGE = 1
    BASIS_REVEAL = 2
    SIFTING = 3
    KEY_ESTABLISHED = 4
    SECURE_CHANNEL = 5
    TERMINATED = 6

class ProtocolViolation(Exception):
    """Raised when a message arrives out of order or an invalid transition is attempted."""
    pass
