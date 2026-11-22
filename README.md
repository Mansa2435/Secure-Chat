# SecureChat
## Secure Communication Between Alice and Bob

SecureChat is a Cryptography and Network Security PBL project that demonstrates secure communication between a sender (Alice) and a receiver (Bob).

The application encrypts Alice's plaintext message before transmission and allows Bob to recover the original message using the correct secret key.

The project also demonstrates how authenticated encryption responds to incorrect keys and ciphertext tampering.

---

## Objectives

- Demonstrate secure communication between Alice and Bob.
- Encrypt plaintext before transmission.
- Decrypt ciphertext using the correct secret key.
- Demonstrate failure when an incorrect key is used.
- Detect modification of encrypted ciphertext.
- Understand confidentiality, authentication and message integrity.
- Test and verify the implementation using multiple test cases.

---

## Technologies Used

- Python
- Tkinter
- Python Cryptography Library
- Fernet Authenticated Encryption
- OpenSSL
- SHA-256 for key fingerprint generation

---

## Project Structure

SecureChat/

- `main.py` - Basic command-line cryptography demonstration
- `crypto_utils.py` - Key generation, encryption and decryption functions
- `gui.py` - SecureChat graphical interface
- `security_tests.py` - Automated security test suite
- `requirements.txt` - Required Python package
- `README.md` - Project documentation

---

## How SecureChat Works

1. A secret encryption key is generated.
2. Alice enters a confidential plaintext message.
3. SecureChat encrypts the plaintext using Fernet.
4. Only ciphertext is displayed in the communication channel.
5. Bob uses the correct secret key to decrypt the ciphertext.
6. The recovered plaintext is displayed to Bob.
7. Security tests demonstrate the effect of incorrect keys and ciphertext modification.

---

## Security Features

### Correct-Key Decryption

Bob can successfully recover Alice's original message when the correct secret key is used.

### Wrong-Key Rejection

A different secret key is generated to simulate an unauthorized user.

Attempting to decrypt the ciphertext using this key results in an `InvalidToken` exception and the attempt is blocked.

### Ciphertext Tampering Detection

The application deliberately modifies one bit of the encrypted ciphertext.

Fernet authentication detects that the ciphertext has been changed and rejects the modified token.

### Key Rotation

A new encryption key can be generated for a new SecureChat session.

### Key Fingerprint

The application displays a shortened SHA-256 fingerprint of the encryption key instead of displaying the secret key itself.

### Security Event Log

Encryption, decryption and security-test events are recorded with timestamps in the graphical interface.

---

## Automated Security Testing

The project includes an independent test script:

`security_tests.py`

The following cases are tested:

1. Correct-key decryption
2. Plaintext is not visible in ciphertext
3. Wrong-key rejection
4. Ciphertext tampering detection
5. Empty-message processing
6. Special-character preservation
7. Unicode-message preservation
8. Different ciphertext generation for repeated encryption

Current test result:

**8 Passed / 0 Failed**

---

## OpenSSL Demonstration

OpenSSL was additionally used to demonstrate symmetric encryption independently from the main SecureChat implementation.

AES-256-CBC with PBKDF2 was used to:

- Encrypt a plaintext file.
- Recover the plaintext using the correct password.
- Demonstrate decryption failure when an incorrect password was supplied.

The OpenSSL demonstration is separate from the Fernet implementation and does not directly decrypt or verify Fernet tokens.

---

## How to Run the Project

### Install dependency

```bash
pip install -r requirements.txt