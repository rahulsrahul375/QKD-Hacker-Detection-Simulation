import sys, os
# Add src to path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(os.path.join(project_root, 'src'))

from qkd.core.sender import generate_aes_key

def test_truncate_more_than_128():
    bit_list = [1] * 200
    key = generate_aes_key(bit_list)
    assert len(key) == 16
    print("Test >128 bits (Truncate): PASSED")

def test_pad_less_than_128():
    bit_list = [1] * 50
    key = generate_aes_key(bit_list)
    assert len(key) == 16
    print("Test <128 bits (Padding): PASSED")

def test_exact_128_bits():
    bit_list = [0, 1] * 64
    key = generate_aes_key(bit_list)
    assert len(key) == 16
    print("Test =128 bits: PASSED")

def test_output_type():
    bit_list = [1] * 128
    key = generate_aes_key(bit_list)
    assert isinstance(key, bytes)
    print("Test Output Type (bytes): PASSED")

if __name__ == "__main__":
    print("Running AES Key Generation Tests...\n")

    test_truncate_more_than_128()
    test_pad_less_than_128()
    test_exact_128_bits()
    test_output_type()

    print("\nAll AES Key Generation Tests Passed Successfully!")