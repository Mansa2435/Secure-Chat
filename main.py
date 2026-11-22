from crypto_utils import generate_key, encrypt_message, decrypt_message
from cryptography.fernet import InvalidToken


# Generate keys
correct_key = generate_key()
wrong_key = generate_key()


# Alice's original message
message = "Hello Bob! This is a secret message."

print("========== SECURE COMMUNICATION TEST ==========")

print("\nOriginal Message:")
print(message)


# Encrypt the message
encrypted_message = encrypt_message(
    message,
    correct_key
)

print("\nEncrypted Message:")
print(encrypted_message)


# TEST 1: Correct key
print("\n---------- TEST 1: CORRECT KEY ----------")

try:
    decrypted_message = decrypt_message(
        encrypted_message,
        correct_key
    )

    print("Decryption Successful!")
    print("Message:", decrypted_message)

except InvalidToken:
    print("Decryption Failed!")


# TEST 2: Wrong key
print("\n---------- TEST 2: WRONG KEY ----------")

try:
    wrong_decryption = decrypt_message(
        encrypted_message,
        wrong_key
    )

    print(wrong_decryption)

except InvalidToken:
    print("ACCESS DENIED: Incorrect key! Decryption failed.")


# TEST 3: Tampering attack
print("\n---------- TEST 3: TAMPERING ATTACK ----------")

tampered_message = bytearray(encrypted_message)

# Modify one bit of the encrypted message
tampered_message[20] ^= 1

tampered_message = bytes(tampered_message)

try:
    tampered_decryption = decrypt_message(
        tampered_message,
        correct_key
    )

    print(tampered_decryption)

except InvalidToken:
    print("WARNING: Ciphertext has been tampered with!")
    print("Message rejected. Integrity verification failed.")


print("\n========== TESTING COMPLETE ==========")