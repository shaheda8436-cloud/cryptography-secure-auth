"""Run a local demonstration of the project's cryptographic utilities."""
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag

from crypto_utils import (
    aes_gcm_decrypt, aes_gcm_encrypt, generate_aes256_key,
    generate_rsa_keypair, rsa_sign_file, rsa_verify_file,
    hash_password, verify_password,
    generate_hmac_sha256, verify_hmac_sha256,
)

OUT = Path("local_keys")
OUT.mkdir(exist_ok=True)

def main():
    print("=== AES-256-GCM ===")
    aes_key = generate_aes256_key()
    message = b"Confidential training message"
    aad = b"project=secure-auth"
    encrypted = aes_gcm_encrypt(aes_key, message, aad)
    decrypted = aes_gcm_decrypt(aes_key, encrypted, aad)
    print("Encrypted envelope:", json.dumps(encrypted, indent=2))
    print("Decrypted:", decrypted.decode())
    print("Authentication verified:", decrypted == message)

    print("\n=== RSA-2048 digital signature ===")
    passphrase = os.environ.get("RSA_PRIVATE_KEY_PASSWORD")
    if not passphrase:
        raise SystemExit(
            "Set RSA_PRIVATE_KEY_PASSWORD in your environment before running "
            "the demo. Do not put the passphrase in source code."
        )
    private_path, public_path = OUT / "private_key.pem", OUT / "public_key.pem"
    generate_rsa_keypair(private_path, public_path, passphrase.encode())
    signature = rsa_sign_file(message, private_path, passphrase.encode())
    print("Signature valid:", rsa_verify_file(message, signature, public_path))
    print("Tampered message valid:",
          rsa_verify_file(message + b"!", signature, public_path))

    print("\n=== bcrypt password hashing ===")
    password = "Example-Training-Password-Change-Me"
    password_hash = hash_password(password, rounds=12)
    print("Stored bcrypt hash:", password_hash)
    print("Correct password:", verify_password(password, password_hash))
    print("Incorrect password:", verify_password("wrong-password", password_hash))

    print("\n=== HMAC-SHA256 ===")
    hmac_secret = os.urandom(32)
    mac = generate_hmac_sha256(message, hmac_secret)
    print("HMAC:", mac)
    print("Valid message:", verify_hmac_sha256(message, hmac_secret, mac))
    print("Tampered message:",
          verify_hmac_sha256(message + b"!", hmac_secret, mac))

    print("\nDemo complete. Keep local_keys/private_key.pem secret; never commit it.")

if __name__ == "__main__":
    main()
