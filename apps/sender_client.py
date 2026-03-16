import json
import os
import sys

# Module validation
try:
    import json
    import cryptography
except ImportError as e:
    print(f"CRITICAL ERROR: Required module missing: {e}")
    sys.exit(1)

# Add project root and src to path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(project_root)
sys.path.append(os.path.join(project_root, 'src'))

from qkd.core.sender import SecureSender
import hmac
import os
import secrets
from qkd.network.classical_channel import ClassicalChannel
from qkd.core.state import ProtocolViolation

AUTH_KEY = "PRE_SHARED_AUTH_KEY_123"

def perform_handshake(sock, enable_attack=False, attack_type="None"):
    """
    Performs the QKD handshake with the receiver.
    Follows Step 1 to Step 5 using an authenticated ClassicalChannel.
    """
    sender = SecureSender(enable_quantum_attack=enable_attack)
    session_id = "HANDSHAKE_SESSION"
    channel = ClassicalChannel(sock, AUTH_KEY, session_id)
    
    if attack_type == "MITM":
        print("[MITM ACTIVE] Message intercepted and re-encrypted.")
    elif enable_attack:
        print("[!] ATTACK SIMULATION ENABLED: Eve is listening...")

    # Step 1: Send Alice's qubits
    print("Step 1: Preparing and sending Alice's qubits...")
    qubits = sender.prepare_qubits(num_qubits=500)
    
    try:
        channel.send({
            "type": "handshake_start",
            "qubits": qubits
        })
        
        # Step 2: Receive Bob's bases
        print("Step 2: Waiting for Bob's bases...")
        msg = channel.receive()
        if not msg or msg.get("type") != "basis_reveal": 
            return None
        bob_bases = msg.get("bob_bases")
        
        # Step 3: Sift locally and reveal Alice's bases
        print("Step 3: Sifting keys and revealing Alice's bases...")
        alice_bases = sender.sift_and_establish_key(bob_bases)
        
        if alice_bases is None:
            print("\n" + "!" * 50)
            print("[!!!] SECURITY ALERT: QBER EXCEEDED THRESHOLD [!!!]")
            print("[!!!] HACKER DETECTED - ABORTING IMMEDIATELY [!!!]")
            print("!" * 50 + "\n")
            
            # Inform receiver of abortion
            channel.send({
                "type": "handshake_confirm",
                "status": "abort"
            })
            return None

        channel.send({
            "type": "basis_reveal",
            "alice_bases": alice_bases
        })
        
        # Step 4: Finalize and send confirmation
        print("Step 4: Sending handshake confirmation...")
        channel.send({
            "type": "handshake_confirm",
            "status": "secure"
        })
        
        return sender

    except ProtocolViolation as e:
        print(f"\n[ALERT] Protocol state violation: {e}")
        sender.terminate_session()
        return None
    except Exception as e:
        print(f"[!] Handshake logic error or MITM: {e}")
        return None

def start_sender_client(host='127.0.0.1', port=5000, enable_attack=False):
    """
    TCP client that performs QKD handshake and sends encrypted messages.
    """
    print(f"--- QKD Sender Client Started ---")
    print(f"Connecting to {host}:{port}...")

    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        client_socket.connect((host, port))
        print(f"[+] Connected to server.")

        # Perform QKD Handshake
        secure_sender = perform_handshake(client_socket, enable_attack=enable_attack)
        
        if not secure_sender:
            print("[!] Secure session could not be established. Closing connection.")
            return

        # Show that key is generated
        key_hex = secure_sender._aes_key.hex()[:8]
        print(f"[+] AES-128 Key Established: {key_hex}...")
        print("\n[+] Secure Messaging Stage Initialized (AES-128-GCM).")
        print("Type your messages below. Type 'exit' to quit.\n")

        from qkd.attacks.simulator import AttackSimulator

        while True:
            try:
                message = input("Send: ")
                if message.lower() == 'exit':
                    break
                if not message:
                    continue

                print(f"[*] Encrypting message...")
                # Encrypt and send
                msg_dict = secure_sender.encrypt_message(message)
                
                print(f"    Nonce: {msg_dict['nonce']}")
                print(f"    CIPH : {msg_dict['ciphertext'][:32]}...")
                
                # Convert to JSON string and then to bytes
                json_msg = json.dumps(msg_dict).encode('utf-8')
                client_socket.sendall(json_msg)
            
            except KeyboardInterrupt:
                break
            except ProtocolViolation as e:
                print(f"\n[ALERT] Protocol violation: {e}")
                secure_sender.terminate_session()
                break
            except Exception as e:
                print(f"[!] Error: {e}")
                break


    except Exception as e:
        print(f"[!] Client error: {e}")
    finally:
        client_socket.close()
        print("--- Sender Client Stopped ---")

if __name__ == "__main__":
    target_host = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    
    # Prompt for Quantum Intercept Attack
    enable_quantum_attack = False
    while True:
        user_input = input("Enable Quantum Intercept Attack? (yes/no): ").strip().lower()
        if user_input == 'yes':
            enable_quantum_attack = True
            print("[+] Attack mode: ENABLED")
            break
        elif user_input == 'no':
            enable_quantum_attack = False
            print("[+] Attack mode: DISABLED")
            break
        else:
            print("[!] Invalid input. Please type 'yes' or 'no'.")

    start_sender_client(host=target_host, enable_attack=enable_quantum_attack)
