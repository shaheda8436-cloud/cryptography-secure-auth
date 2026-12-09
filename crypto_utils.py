"""Cryptographic utilities for the educational secure-auth project.

Requires: cryptography, bcrypt
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from pathlib import Path
from typing import Union

import bcrypt
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BytesLike = Union[bytes, bytearray, memoryview]
AES_KEY_BYTES = 32       # 256 bits
GCM_NONCE_BYTES = 12     # 96 bits, recommended for GCM
RSA_KEY_SIZE = 2048


def generate_aes256_key() -> bytes:
    """Return a cryptographically random 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def aes_gcm_encrypt(key: BytesLike, plaintext: BytesLike,
                    associated_data: BytesLike | None = None) -> dict[str, str]:
    """Encrypt bytes with AES-256-GCM; return a Base64 nonce/ciphertext envelope.

    The ciphertext includes the GCM authentication tag. Never reuse a nonce
    with the same key.
    """
    key = bytes(key)
    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-256 requires a 32-byte key")
    nonce = os.urandom(GCM_NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(
        nonce, bytes(plaintext),
        None if associated_data is None else bytes(associated_data)
    )
    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def aes_gcm_decrypt(key: BytesLike, envelope: dict[str, str],
                    associated_data: BytesLike | None = None) -> bytes:
    """Authenticate and decrypt an AES-GCM envelope.

    Invalid keys, modified ciphertext, nonce, or associated data cause failure.
    """
    key = bytes(key)
    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-256 requires a 32-byte key")
    nonce = base64.b64decode(envelope["nonce"], validate=True)
    ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
    if len(nonce) != GCM_NONCE_BYTES:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    return AESGCM(key).decrypt(
        nonce, ciphertext,
        None if associated_data is None else bytes(associated_data)
    )


def generate_rsa_keypair(private_key_path: str | Path,
                         public_key_path: str | Path,
                         passphrase: bytes) -> None:
    """Generate RSA-2048 keys; encrypt the PEM private key with passphrase."""
    if not passphrase:
        raise ValueError("A non-empty private-key passphrase is required")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=RSA_KEY_SIZE,
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_path, public_path = Path(private_key_path), Path(public_key_path)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)
    # Restrict private-key file permissions where the OS supports POSIX modes.
    try:
        os.chmod(private_path, 0o600)
    except OSError:
        pass


def _load_private_key(path: str | Path, passphrase: bytes):
    return serialization.load_pem_private_key(
        Path(path).read_bytes(), password=passphrase
    )


def _load_public_key(path: str | Path):
    return serialization.load_pem_public_key(Path(path).read_bytes())


def rsa_sign_file(message: BytesLike, private_key_path: str | Path,
                   passphrase: bytes) -> bytes:
    """Sign a message with RSA-PSS and SHA-256."""
    private_key = _load_private_key(private_key_path, passphrase)
    return private_key.sign(
        bytes(message),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def rsa_verify_file(message: BytesLike, signature: BytesLike,
                    public_key_path: str | Path) -> bool:
    """Verify an RSA-PSS signature. Return False for invalid signatures."""
    public_key = _load_public_key(public_key_path)
    try:
        public_key.verify(
            bytes(signature), bytes(message),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def hash_password(password: str, rounds: int = 12) -> str:
    """Hash a password using bcrypt. Store the returned hash, never the password."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")
    if not 4 <= rounds <= 16:
        raise ValueError("bcrypt rounds must be between 4 and 16")
    salt = bcrypt.gensalt(rounds=rounds)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, stored_hash: str) -> bool:
    """Safely verify a password against a bcrypt hash."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
    except (ValueError, TypeError, AttributeError):
        return False


def generate_hmac_sha256(message: BytesLike, secret: BytesLike) -> str:
    """Create a hex-encoded HMAC-SHA256 message authentication code."""
    if not secret:
        raise ValueError("HMAC secret must not be empty")
    return hmac.new(bytes(secret), bytes(message), hashlib.sha256).hexdigest()


def verify_hmac_sha256(message: BytesLike, secret: BytesLike, supplied_mac: str) -> bool:
    """Verify an HMAC using constant-time comparison."""
    expected = generate_hmac_sha256(message, secret)
    return hmac.compare_digest(expected, supplied_mac)
