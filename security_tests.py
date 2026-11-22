from crypto_utils import (
    generate_key,
    encrypt_message,
    decrypt_message
)

from cryptography.fernet import InvalidToken


passed = 0
failed = 0


def result(test_name, success):

    global passed, failed

    if success:
        passed += 1
        print(f"[PASS] {test_name}")
    else:
        failed += 1
        print(f"[FAIL] {test_name}")


print("\n========================================")
print("     SECURECHAT SECURITY TEST SUITE")
print("========================================\n")


# ------------------------------------------------
# TEST 1 - Correct key
# ------------------------------------------------

key = generate_key()

message = "Confidential message from Alice."

ciphertext = encrypt_message(
    message,
    key
)

decrypted = decrypt_message(
    ciphertext,
    key
)

result(
    "Correct key decrypts original message",
    decrypted == message
)


# ------------------------------------------------
# TEST 2 - Ciphertext differs from plaintext
# ------------------------------------------------

result(
    "Plaintext is not visible in ciphertext",
    message.encode() not in ciphertext
)


# ------------------------------------------------
# TEST 3 - Wrong key
# ------------------------------------------------

wrong_key = generate_key()

try:

    decrypt_message(
        ciphertext,
        wrong_key
    )

    result(
        "Wrong key is rejected",
        False
    )

except InvalidToken:

    result(
        "Wrong key is rejected",
        True
    )


# ------------------------------------------------
# TEST 4 - Ciphertext tampering
# ------------------------------------------------

tampered = bytearray(ciphertext)

tampered[20] ^= 1

tampered = bytes(tampered)

try:

    decrypt_message(
        tampered,
        key
    )

    result(
        "Modified ciphertext is detected",
        False
    )

except InvalidToken:

    result(
        "Modified ciphertext is detected",
        True
    )


# ------------------------------------------------
# TEST 5 - Empty message
# ------------------------------------------------

empty_ciphertext = encrypt_message(
    "",
    key
)

empty_decrypted = decrypt_message(
    empty_ciphertext,
    key
)

result(
    "Empty message can be securely processed",
    empty_decrypted == ""
)


# ------------------------------------------------
# TEST 6 - Special characters
# ------------------------------------------------

special_message = "Hello Bob! @#$%^&*() 12345"

special_ciphertext = encrypt_message(
    special_message,
    key
)

special_decrypted = decrypt_message(
    special_ciphertext,
    key
)

result(
    "Special characters are preserved",
    special_decrypted == special_message
)


# ------------------------------------------------
# TEST 7 - Unicode
# ------------------------------------------------

unicode_message = "Secure message 🔐 नमस्ते"

unicode_ciphertext = encrypt_message(
    unicode_message,
    key
)

unicode_decrypted = decrypt_message(
    unicode_ciphertext,
    key
)

result(
    "Unicode messages are preserved",
    unicode_decrypted == unicode_message
)


# ------------------------------------------------
# TEST 8 - Different encryption output
# ------------------------------------------------

ciphertext_1 = encrypt_message(
    message,
    key
)

ciphertext_2 = encrypt_message(
    message,
    key
)

result(
    "Same plaintext produces different ciphertext",
    ciphertext_1 != ciphertext_2
)


# ------------------------------------------------
# FINAL RESULT
# ------------------------------------------------

print("\n========================================")
print("              TEST RESULTS")
print("========================================")

print(f"Passed : {passed}")
print(f"Failed : {failed}")
print(f"Total  : {passed + failed}")

if failed == 0:

    print("\nSTATUS: ALL SECURITY TESTS PASSED")

else:

    print("\nSTATUS: SOME SECURITY TESTS FAILED")

print("========================================\n")