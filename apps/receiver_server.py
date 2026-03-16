import socket
import sys
import os
import json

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

from qkd.network.classical_channel import ClassicalChannel
from qkd.core.receiver import SecureReceiver
from qkd.security.secure_channel import ReplayAttackDetected
from qkd.core.state import ProtocolViolation

AUTH_KEY = "PRE_SHARED_AUTH_KEY_123"

def handle_handshake(client_socket):
    """
    Handles the multi-step QKD handshake with the client using an authenticated ClassicalChannel.
    """
    receiver = SecureReceiver()
    session_id = "HANDSHAKE_SESSION" # Simple session ID for handshake
    channel = ClassicalChannel(client_socket, AUTH_KEY, session_id)
    
    try:
        # Step 1: Receive qubits from Alice
        print("[*] Waiting for qubits from Alice...")
        msg = channel.receive()
        if not msg:
            return None
            
        if msg.get("type") != "handshake_start":
            print("[!] Unexpected message type during Step 1.")
            return None
            
        qubits = msg.get("qubits")
        
        # Step 2: Bob measures and sends his bases
        print("[*] Measuring qubits and revealing bases...")
        bob_bases = receiver.process_qubits(qubits)
        channel.send({
            "type": "basis_reveal",
            "bob_bases": bob_bases
        })
        
        # Step 3: Receive Alice's bases
        print("[*] Waiting for Alice's bases...")
        msg = channel.receive()
        if not msg:
            return None
            
        if msg.get("type") != "basis_reveal":
            print("[!] Unexpected message type during Step 3.")
            return None
            
        alice_bases = msg.get("alice_bases")
        
        # Step 4: Sift keys and establish AES key
        print("[*] Sifting keys and establishing AES-128 key...")
        receiver.sift_and_establish_key(alice_bases)
        
        # Step 5: Receive confirmation and finalize
        msg = channel.receive()
        if not msg:
            return None
            
        if msg.get("type") == "handshake_confirm":
            if msg.get("status") == "secure":
                print("[+] Handshake Secure! Ready for encrypted communication.")
                return receiver
            else:
                print("[!] Handshake failed: Sender rejected the session.")
                return None
        
        return None

    except ProtocolViolation as e:
        print(f"\n[ALERT] Protocol state violation during handshake: {e}")
        receiver.terminate_session()
        return None
    except Exception as e:
        print(f"[!] Handshake error or MITM detected: {e}")
        return None

def start_receiver_server(host='0.0.0.0', port=5000):
    """
    TCP server that performs QKD handshake and receives encrypted messages.
    """
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server_socket.bind((host, port))
        server_socket.listen(1)
        print(f"--- QKD Receiver Server Started ---")
        print(f"Listening on {host}:{port}...")

        while True:
            try:
                client_socket, client_address = server_socket.accept()
                print(f"\n[+] Connection from {client_address}")

                # Perform QKD Handshake
                secure_receiver = handle_handshake(client_socket)
                
                if secure_receiver:
                    # Show key established
                    key_hex = secure_receiver._aes_key.hex()[:8]
                    print(f"[+] AES-128 Key Established: {key_hex}...")
                    print("[*] Entering Secure Messaging Stage (AES-128-GCM)...")
                    
                    while True:
                        data = client_socket.recv(4096)
                        if not data:
                            print(f"[-] Client {client_address} disconnected.")
                            break
                        
                        try:
                            # Parse JSON message
                            msg_dict = json.loads(data.decode('utf-8'))
                            
                            print(f"[*] Encrypted message received:")
                            print(f"    Nonce: {msg_dict.get('nonce')}")
                            print(f"    CIPH : {msg_dict.get('ciphertext')[:32]}...")

                            try:
                                plaintext = secure_receiver.decrypt_message(msg_dict)
                                print(f"[INFO] AES-GCM decryption successful")
                                print(f"[SECURE] Message integrity verified")
                                print(f"[SECURE] Decrypted Message: {plaintext}")
                            except ReplayAttackDetected as e:
                                print(f"\n" + "!" * 50)
                                print(f"[ALERT] Encrypted channel replay detected")
                                print(f"[SESSION TERMINATED]")
                                print("!" * 50 + "\n")
                                break # Terminate session
                            except ProtocolViolation as e:
                                print(f"\n" + "!" * 50)
                                print(f"[ALERT] Protocol violation detected: {e}")
                                print(f"[SESSION TERMINATED]")
                                print("!" * 50 + "\n")
                                break # Terminate session
                            except ValueError as e:
                                print(f"\n" + "!" * 50)
                                print(f"[ERROR] {e}")
                                print(f"[ALERT] Ciphertext tampering detected")
                                print(f"[SESSION TERMINATED]")
                                print("!" * 50 + "\n")
                                break # Terminate session
                            except Exception as e:
                                print(f"[!] Decryption error: {e}")
                                break
                            
                        except json.JSONDecodeError:
                            print(f"[!] Error: Received invalid JSON data.")
                            break
                        except Exception as e:
                            print(f"[!] Error processing received data: {e}")
                            break


                else:
                    print("[!] Session rejected: Handshake failed.")

                client_socket.close()

            except KeyboardInterrupt:
                break
            except Exception as e:
                print(f"[!] Server error: {e}")

    finally:
        server_socket.close()
        print("--- Receiver Server Stopped ---")

if __name__ == "__main__":
    start_receiver_server()
