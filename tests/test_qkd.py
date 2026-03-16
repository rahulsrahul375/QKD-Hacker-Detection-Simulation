import sys, os
# Add src to path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(os.path.join(project_root, 'src'))

from qkd.core import sender as sender_core

def run_test_cases():
    print("--- Running BB84 QKD Simulation Tests ---\n")
    
    # Test Case 1: Secure Session (No Eve)
    print("Test Case 1: Secure Session (Eve Disabled)")
    key1 = sender_core.perform_qkd(num_qubits=500, eve_enabled=False)
    if key1 is not None:
        print(f"Result: SUCCESS - Shared Key (first 10 bits): {key1[:10]}...")
    else:
        print("Result: FAILED - Key was rejected incorrectly.")
    
    print("\n" + "="*40 + "\n")
    
    # Test Case 2: Intercept-Resend Attack (Eve Enabled)
    print("Test Case 2: Hacker Detection (Eve Enabled)")
    key2 = sender_core.perform_qkd(num_qubits=500, eve_enabled=True)
    if key2 is None:
        print("Result: SUCCESS - Hacker was detected as expected.")
    else:
        print("Result: FAILED - Hacker went undetected.")

if __name__ == "__main__":
    run_test_cases()
