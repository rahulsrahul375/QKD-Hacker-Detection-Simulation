import socket
import threading
import sys

def format_data(data):
    """Formats raw bytes into a hex/ASCII display."""
    try:
        # Try to decode as UTF-8 for handshake JSON visibility
        text = data.decode('utf-8').strip()
        return f"[TEXT]: {text}"
    except UnicodeDecodeError:
        # Fallback to hex for encrypted ciphertext
        hex_data = data.hex()
        return f"[HEX]: {hex_data[:64]}{'...' if len(hex_data) > 64 else ''}"

def forward_data(source_sock, destination_sock, direction_label):
    """Forwards data between two sockets and logs the content."""
    try:
        while True:
            data = source_sock.recv(16384)
            if not data:
                break
            
            print(f"\n[{direction_label}] Packet Intercepted ({len(data)} bytes):")
            print(f"{format_data(data)}")
            
            destination_sock.sendall(data)
    except Exception as e:
        print(f"[!] Error forwarding {direction_label}: {e}")
    finally:
        source_sock.close()
        destination_sock.close()

def start_sniffer(listen_port=5001, target_host='127.0.0.1', target_port=5000):
    """
    Transparent TCP Proxy that sniffs and displays traffic.
    """
    proxy_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        proxy_socket.bind(('127.0.0.1', listen_port))
        proxy_socket.listen(5)
        print(f"--- QKD Network Sniffer Started ---")
        print(f"Proxying: 127.0.0.1:{listen_port} -> {target_host}:{target_port}")
        print(f"Listening for connections...\n")

        while True:
            client_sock, client_addr = proxy_socket.accept()
            print(f"[+] Eavesdropping on connection from {client_addr}")

            try:
                # Connect to the real receiver
                server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                server_sock.connect((target_host, target_port))

                # Start two threads for bi-directional forwarding
                t1 = threading.Thread(target=forward_data, args=(client_sock, server_sock, "SENDER -> RECEIVER"))
                t2 = threading.Thread(target=forward_data, args=(server_sock, client_sock, "RECEIVER -> SENDER"))
                
                t1.daemon = True
                t2.daemon = True
                
                t1.start()
                t2.start()

            except Exception as e:
                print(f"[!] Could not connect to target receiver: {e}")
                client_sock.close()

    except KeyboardInterrupt:
        print("\n[!] Sniffer stopping...")
    finally:
        proxy_socket.close()

if __name__ == "__main__":
    start_sniffer()
