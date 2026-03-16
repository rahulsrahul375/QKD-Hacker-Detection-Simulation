import socket

def send_test_message(message="Hello Receiver!", host='localhost', port=5000):
    """
    Connects to the receiver server and sends a test message.
    """
    try:
        # Create a TCP/IP socket
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        
        # Connect to the server
        client_socket.connect((host, port))
        print(f"Connected to server at {host}:{port}")

        # Send the message
        print(f"Sending: {message}")
        client_socket.sendall(message.encode('utf-8'))
        
        # Close the connection
        client_socket.close()
        print("Connection closed.")

    except Exception as e:
        print(f"Error connecting to server: {e}")

if __name__ == "__main__":
    send_test_message()
