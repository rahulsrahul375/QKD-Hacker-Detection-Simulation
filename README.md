# 🔐 Quantum Key Distribution (QKD) + Hacker Detection System

---

## 1. 🚨 The Problem

Modern communication systems rely on **classical encryption algorithms** (such as RSA and AES) to secure data. However, these algorithms face two critical threats:

- **Quantum Computing Threat**: Sufficiently powerful quantum computers can break RSA and other public-key cryptosystems using algorithms like Shor's algorithm, rendering today's encrypted communications vulnerable in the near future.
- **Undetectable Eavesdropping**: In classical networks, an attacker (Eve) can silently intercept and copy data in transit — **without leaving any trace** — making intrusion detection extremely difficult.

Additionally, classical networks are vulnerable to a range of well-known attacks:
- **Man-in-the-Middle (MITM) Attacks** — Intercepting and altering messages between two parties
- **Replay Attacks** — Re-transmitting captured encrypted packets to fool the receiver
- **Ciphertext Tampering** — Modifying encrypted data in transit to corrupt or manipulate messages
- **Intercept-Resend Attacks** — Measuring quantum bits and resending fabricated ones

---

## 2. ✅ My Solution

This project implements a **Quantum Key Distribution (QKD) system based on the BB84 protocol**, combined with a **multi-layer hacker detection engine** to address both quantum and classical threats.

### Key ideas behind the solution:

- **BB84 Protocol for Quantum-Safe Key Exchange**  
  Alice (sender) and Bob (receiver) exchange cryptographic keys using quantum bits (qubits) encoded in two non-orthogonal bases. Any eavesdropping by Eve **disturbs the quantum state**, causing detectable errors — a fundamental property of quantum mechanics.

- **QBER-Based Intrusion Detection (Quantum Bit Error Rate)**  
  After key sifting, the system calculates the **QBER**. If the error rate exceeds **20%**, it is statistically certain that an eavesdropper is present. The session is immediately **terminated** and keys are wiped.

- **AES-GCM Encryption for Secure Messaging**  
  Once a quantum-safe key is established, all messages are encrypted using **AES-256-GCM** — an authenticated encryption scheme that detects both tampering and decryption failures.

- **Replay Attack Defense via Nonce Tracking**  
  Every message carries a unique cryptographic nonce. The `SecureChannel` tracks all previously seen nonces and **raises an alert** if a replay is detected.

- **Protocol State Machine**  
  A strict **finite state machine (FSM)** governs the QKD session lifecycle (`INIT → QKD_EXCHANGE → BASIS_REVEAL → SIFTING → KEY_ESTABLISHED → SECURE_CHANNEL → TERMINATED`). Any out-of-order step triggers an immediate **`ProtocolViolation`** error and session termination.

- **Classical MITM Detection**  
  HMAC-based authentication is used on the classical channel. If a MITM attack modifies basis data, the authentication check **fails and the session is aborted**.

---

## 3. 📦 My Project

### Project Overview
**QKD + Hacker Detection System** is a Python-based simulation of a quantum-secure communication pipeline with real-time attack simulation and detection, backed by a graphical user interface.

### Project Structure

```
Qkd+Hacker detection/
│
├── apps/                          # Application entry points
│   ├── qkd_gui.py                 # Tkinter-based GUI for simulation
│   ├── sender_client.py           # Alice (sender) client logic
│   ├── receiver_server.py         # Bob (receiver) server logic
│   └── sniffer.py                 # Network packet sniffer utility
│
├── src/qkd/                       # Core QKD library
│   ├── core/
│   │   ├── sender.py              # BB84 protocol, SecureSender class, QBER calculation
│   │   ├── receiver.py            # Bob's qubit measurement and key sifting
│   │   └── state.py               # Protocol FSM states
│   ├── attacks/
│   │   └── simulator.py           # AttackSimulator: replay, tampering, MITM
│   ├── network/
│   │   └── classical_channel.py   # Classical channel with MITM simulation
│   └── security/
│       ├── secure_channel.py      # AES-GCM encryption + nonce/replay protection
│       └── authentication.py      # HMAC-based message authentication
│
└── tests/                         # Unit & integration tests
    ├── test_qkd.py
    ├── test_key_gen.py
    ├── test_encryption.py
    ├── test_replay_attack.py
    ├── test_classical_mitm.py
    ├── test_gcm_tampering.py
    ├── test_protocol_state.py
    ├── test_secure_sender.py
    ├── test_receiver.py
    └── test_strict_replay.py
```

### Features at a Glance

| Feature | Description |
|---|---|
| 🔬 BB84 QKD Protocol | Quantum key exchange simulation with basis reconciliation |
| 📊 QBER Detection | Automated eavesdropper detection via error rate analysis |
| 🔒 AES-256-GCM Encryption | Authenticated encryption for all post-handshake messages |
| 🔁 Replay Attack Detection | Nonce-based strict replay prevention |
| 🛑 Protocol State Machine | FSM enforces correct protocol sequencing |
| 🕵️ Attack Simulator | Simulate Intercept-Resend, MITM, Replay, and Tampering attacks |
| 🖥️ GUI Dashboard | Real-time visual feedback with color-coded security alerts |

### Technologies Used

- **Python 3.x**
- **Tkinter** — GUI framework
- **cryptography** library — AES-GCM encryption via `AESGCM`
- **socket** — TCP-based classical channel communication
- **threading** — Concurrent server/client handling
- **unittest** — Test suite for all core modules

### How to Run

**1. Start the Receiver (Bob's Server):**
```bash
python apps/receiver_server.py
```

**2. Start the GUI (Alice's Client):**
```bash
python apps/qkd_gui.py
```

**3. Run Tests:**
```bash
python -m pytest tests/
```

> **Note:** Run commands from the root of the project directory. Ensure the `cryptography` package is installed:
> ```bash
> pip install cryptography
> ```

---

*Built to explore the intersection of quantum cryptography and cybersecurity.*
