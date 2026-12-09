"""Unit tests for crypto_utils.py. Run: python -m unittest -v"""
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag

from crypto_utils import (
    aes_gcm_decrypt, aes_gcm_encrypt, generate_aes256_key,
    generate_rsa_keypair, rsa_sign_file, rsa_verify_file,
    hash_password, verify_password,
    generate_hmac_sha256, verify_hmac_sha256,
)


class CryptoUtilityTests(unittest.TestCase):
    def test_aes_round_trip(self):
        key = generate_aes256_key()
        envelope = aes_gcm_encrypt(key, b"hello", b"metadata")
        self.assertEqual(aes_gcm_decrypt(key, envelope, b"metadata"), b"hello")

    def test_aes_detects_tampering(self):
        key = generate_aes256_key()
        envelope = aes_gcm_encrypt(key, b"hello")
        envelope["ciphertext"] = envelope["ciphertext"][:-4] + "AAAA"
        with self.assertRaises((InvalidTag, ValueError)):
            aes_gcm_decrypt(key, envelope)

    def test_aes_rejects_wrong_key_length(self):
        with self.assertRaises(ValueError):
            aes_gcm_encrypt(b"short", b"hello")

    def test_rsa_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            private, public = Path(tmp) / "private.pem", Path(tmp) / "public.pem"
            generate_rsa_keypair(private, public, b"test-only-passphrase")
            signature = rsa_sign_file(b"document", private, b"test-only-passphrase")
            self.assertTrue(rsa_verify_file(b"document", signature, public))
            self.assertFalse(rsa_verify_file(b"changed", signature, public))

    def test_bcrypt(self):
        stored = hash_password("correct horse battery staple", rounds=4)
        self.assertTrue(verify_password("correct horse battery staple", stored))
        self.assertFalse(verify_password("incorrect", stored))

    def test_hmac(self):
        secret, message = b"secret test key", b"message"
        mac = generate_hmac_sha256(message, secret)
        self.assertTrue(verify_hmac_sha256(message, secret, mac))
        self.assertFalse(verify_hmac_sha256(b"tampered", secret, mac))


if __name__ == "__main__":
    unittest.main()
