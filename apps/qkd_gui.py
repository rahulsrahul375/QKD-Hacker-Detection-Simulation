import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import socket
import json
import sys
import os

# Module validation
try:
    import json
    import cryptography
except ImportError as e:
    print(f"CRITICAL ERROR: Required module missing: {e}")
    sys.exit(1)

# Adjust path to import from qkd package
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(ROOT_DIR)
sys.path.append(os.path.join(ROOT_DIR, 'src'))

try:
    from apps.sender_client import perform_handshake
    from qkd.core.sender import SecureSender
    from qkd.network import classical_channel
except ImportError as e:
    print(f"[!] Import error: {e}")
    messagebox.showerror("Import Error", f"Could not import project logic: {e}")
    sys.exit(1)

class QKDGui:
    def __init__(self, root):
        self.root = root
        self.root.title("Quantum Secure Communication System")
        self.root.geometry("700x800")
        
        self.secure_sender = None
        self.client_socket = None
        self.is_connected = False

        self.setup_ui()

    def setup_ui(self):
        # Main Container
        main_frame = ttk.Frame(self.root, padding="15")
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Section 1: Connection Settings
        conn_frame = ttk.LabelFrame(main_frame, text=" Connection Settings ", padding="10")
        conn_frame.pack(fill=tk.X, pady=(0, 10))

        ttk.Label(conn_frame, text="Server IP:").grid(row=0, column=0, sticky=tk.W, padx=5)
        self.ip_entry = ttk.Entry(conn_frame)
        self.ip_entry.insert(0, "127.0.0.1")
        self.ip_entry.grid(row=0, column=1, sticky=tk.EW, padx=5)

        ttk.Label(conn_frame, text="Port:").grid(row=1, column=0, sticky=tk.W, padx=5)
        self.port_entry = ttk.Entry(conn_frame)
        self.port_entry.insert(0, "5000")
        self.port_entry.grid(row=1, column=1, sticky=tk.EW, padx=5)

        self.connect_btn = ttk.Button(conn_frame, text="Connect", command=self.start_connection_thread)
        self.connect_btn.grid(row=0, column=2, rowspan=2, padx=10, sticky=tk.NSEW)
        conn_frame.columnconfigure(1, weight=1)

        # Section 2: Attack Simulation
        attack_frame = ttk.LabelFrame(main_frame, text=" Attack Simulation ", padding="10")
        attack_frame.pack(fill=tk.X, pady=(0, 10))

        self.attack_type = tk.StringVar(value="None")
        
        attacks = [
            ("Intercept-Resend Attack", "Intercept"),
            ("Classical MITM Attack", "MITM"),
            ("Replay Attack", "Replay"),
            ("Ciphertext Tampering Attack", "Tampering")
        ]

        self.attack_checks = []
        for text, val in attacks:
            chk = ttk.Radiobutton(attack_frame, text=text, variable=self.attack_type, value=val)
            chk.pack(anchor=tk.W)
            self.attack_checks.append(chk)
            
        ttk.Radiobutton(attack_frame, text="No Attack", variable=self.attack_type, value="None").pack(anchor=tk.W)

        # Security Note
        info_label = ttk.Label(attack_frame, text="Note: QKD ensures secure key exchange but classical authentication\nis required to prevent MITM.", 
                               font=("Segoe UI", 8, "italic"), foreground="gray")
        info_label.pack(pady=(5, 0), anchor=tk.W)

        # Section 3: QKD Status
        status_frame = ttk.LabelFrame(main_frame, text=" QKD Status ", padding="10")
        status_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        self.log_area = scrolledtext.ScrolledText(status_frame, height=10, state='disabled', font=("Consolas", 10))
        self.log_area.pack(fill=tk.BOTH, expand=True)
        
        # Tags for colored logging
        self.log_area.tag_configure("red", foreground="red", font=("Consolas", 10, "bold"))
        self.log_area.tag_configure("green", foreground="green")
        self.log_area.tag_configure("blue", foreground="blue")

        # Section 4: Secure Messaging
        self.msg_frame = ttk.LabelFrame(main_frame, text=" Secure Messaging ", padding="10")
        self.msg_frame.pack(fill=tk.X, pady=(0, 10))
        self.toggle_messaging_state(False)

        ttk.Label(self.msg_frame, text="Message:").grid(row=0, column=0, sticky=tk.W, padx=5)
        self.msg_entry = ttk.Entry(self.msg_frame)
        self.msg_entry.grid(row=0, column=1, sticky=tk.EW, padx=5)
        self.msg_entry.bind("<Return>", lambda e: self.send_message())

        self.send_btn = ttk.Button(self.msg_frame, text="Send", command=self.send_message)
        self.send_btn.grid(row=0, column=2, padx=5)
        self.msg_frame.columnconfigure(1, weight=1)

        # Details display
        details_frame = ttk.Frame(self.msg_frame)
        details_frame.grid(row=1, column=0, columnspan=3, sticky=tk.EW, pady=5)
        
        ttk.Label(details_frame, text="IV:").grid(row=0, column=0, sticky=tk.NW)
        self.iv_label = ttk.Label(details_frame, text="---", font=("Consolas", 9))
        self.iv_label.grid(row=0, column=1, sticky=tk.W, padx=5)

        ttk.Label(details_frame, text="Ciphertext:").grid(row=1, column=0, sticky=tk.NW)
        self.ciph_label = ttk.Label(details_frame, text="---", font=("Consolas", 9), wraplength=400)
        self.ciph_label.grid(row=1, column=1, sticky=tk.W, padx=5)

        ttk.Label(details_frame, text="Response:").grid(row=2, column=0, sticky=tk.NW)
        self.resp_label = ttk.Label(details_frame, text="---", font=("Consolas", 9, "italic"))
        self.resp_label.grid(row=2, column=1, sticky=tk.W, padx=5)

    def log(self, text, tag=None):
        self.log_area.configure(state='normal')
        self.log_area.insert(tk.END, text + "\n", tag)
        self.log_area.see(tk.END)
        self.log_area.configure(state='disabled')

    def toggle_messaging_state(self, enabled):
        state = 'normal' if enabled else 'disabled'
        for child in self.msg_frame.winfo_children():
            try:
                child.configure(state=state)
            except:
                pass
        
        # Keep radio buttons enabled/disabled appropriately
        chk_state = 'disabled' if enabled else 'normal'
        for chk in self.attack_checks:
            chk.configure(state=chk_state)

    def start_connection_thread(self):
        if self.is_connected:
            self.disconnect()
            return
        
        ip = self.ip_entry.get().strip()
        try:
            port = int(self.port_entry.get().strip())
        except ValueError:
            messagebox.showerror("Input Error", "Port must be a number.")
            return

        self.connect_btn.configure(state='disabled')
        # All radio buttons disabled during connection
        for chk in self.attack_checks:
            chk.configure(state='disabled')
        self.log("Connecting to server...")
        
        thread = threading.Thread(target=self.perform_qkd, args=(ip, port), daemon=True)
        thread.start()

    def perform_qkd(self, ip, port):
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.client_socket.connect((ip, port))
            self.log("[+] Connected to server.", "green")
            
            attack_val = self.attack_type.get()
            enable_quantum_attack = (attack_val == "Intercept")
            
            if attack_val == "MITM":
                self.log("[!] ATTACK SIMULATION ENABLED: Classical MITM Interception", "red")
                classical_channel.attack_config["classical_mitm"] = True
            else:
                classical_channel.attack_config["classical_mitm"] = False

            if attack_val == "Intercept":
                self.log("[!] ATTACK SIMULATION ENABLED: Eve is listening (Intercept-Resend)", "red")
            elif attack_val != "None" and attack_val != "MITM":
                self.log(f"[!] ATTACK SIMULATION ENABLED: {attack_val} Attack", "red")

            # Monkey-patching print to redirect logs from perform_handshake
            import builtins
            original_print = builtins.print
            def custom_print(*args, **kwargs):
                text = " ".join(map(str, args))
                if "QBER EXCEEDED" in text or "HACKER DETECTED" in text:
                    self.log(text, "red")
                elif "Step" in text or "Establishing" in text:
                    self.log(text, "blue")
                else:
                    self.log(text)
            
            builtins.print = custom_print
            
            try:
                # MITM simulation: we pass it down to perform_handshake
                self.secure_sender = perform_handshake(self.client_socket, 
                                                       enable_attack=enable_quantum_attack, 
                                                       attack_type=attack_val)
            finally:
                builtins.print = original_print

            if self.secure_sender:
                key_hex = self.secure_sender._aes_key.hex()[:8]
                self.log(f"[+] Key Established: {key_hex}...", "green")
                self.root.after(0, lambda: self.on_handshake_success())
            else:
                self.log("[!] Handshake failed or aborted.", "red")
                self.root.after(0, lambda: self.on_handshake_fail())

        except Exception as e:
            self.log(f"[!] Error: {e}", "red")
            self.root.after(0, lambda: self.on_handshake_fail())

    def on_handshake_success(self):
        self.is_connected = True
        self.connect_btn.configure(text="Disconnect", state='normal')
        self.toggle_messaging_state(True)
        messagebox.showinfo("Success", "Secure session established!")

    def on_handshake_fail(self):
        self.is_connected = False
        self.connect_btn.configure(text="Connect", state='normal')
        for chk in self.attack_checks:
            chk.configure(state='normal')
        if self.client_socket:
            self.client_socket.close()

    def disconnect(self):
        if self.client_socket:
            self.client_socket.close()
        self.is_connected = False
        self.secure_sender = None
        self.connect_btn.configure(text="Connect")
        for chk in self.attack_checks:
            chk.configure(state='normal')
        self.toggle_messaging_state(False)
        self.log("Disconnected from server.")

    def send_message(self):
        if not self.secure_sender or not self.is_connected:
            return

        message = self.msg_entry.get().strip()
        if not message:
            return
        
        if message.lower() == 'exit':
            self.disconnect()
            return

        from qkd.attacks.simulator import AttackSimulator

        try:
            attack_val = self.attack_type.get()
            
            # Encrypt message (now returns a dict)
            msg_dict = self.secure_sender.encrypt_message(message)
            
            # Apply Tampering Attack
            if attack_val == "Tampering":
                msg_dict = AttackSimulator.tamper_ciphertext(msg_dict)
                self.log("[Tampering Attack] Ciphertext modified before transmission.", "red")
            
            # Apply MITM logging (classical MITM is handled in handshake usually, 
            # but we can show it here too if needed)
            if attack_val == "MITM":
                self.log("[MITM ACTIVE] Message intercepted and re-encrypted.", "red")

            def do_send(data_dict, log_text=None):
                json_msg = json.dumps(data_dict).encode('utf-8')
                self.client_socket.sendall(json_msg)
                if log_text:
                    self.log(log_text)

            # Replay Attack Logic
            if attack_val == "Replay":
                # Send once normally
                do_send(msg_dict, f"Sent: {message}")
                self.log(f"[Replay Attack] Capture encrypted packet. Resending in 3s...", "blue")
                
                # Resend after 3 seconds in a separate thread
                def delayed_replay():
                    import time
                    time.sleep(3)
                    try:
                        json_msg = json.dumps(msg_dict).encode('utf-8')
                        self.client_socket.sendall(json_msg)
                        self.log("[Replay Attack] Previous ciphertext resent.", "red")
                    except:
                        pass
                
                threading.Thread(target=delayed_replay, daemon=True).start()
            else:
                do_send(msg_dict, f"Sent: {message}")

            self.iv_label.configure(text=f"Nonce: {msg_dict['nonce']}")
            self.ciph_label.configure(text=f"Ciph: {msg_dict['ciphertext'][:64]}...")
            
            self.msg_entry.delete(0, tk.END)
            self.resp_label.configure(text="Sent to server...")


        except Exception as e:
            self.log(f"[!] Send error: {e}", "red")
            self.disconnect()


if __name__ == "__main__":
    root = tk.Tk()
    app = QKDGui(root)
    root.mainloop()
