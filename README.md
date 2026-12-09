# Cryptography, Key Management & Secure Authentication

A Python learning project demonstrating authenticated symmetric encryption,
asymmetric digital signatures, password hashing, and message authentication.

## Features

- **AES-256-GCM:** authenticated encryption/decryption using a fresh random
  96-bit nonce for every encryption operation. Supports associated data (AAD).
- **RSA-2048:** RSA key-pair generation and RSA-PSS/SHA-256 digital signatures.
  The private PEM key is encrypted with a passphrase.
- **bcrypt:** salted password hashing with a configurable work factor.
- **HMAC-SHA256:** message integrity/authentication with constant-time comparison.
- **Tests:** unit tests cover normal operation and tampering detection.

## Project structure

```text
cryptography-secure-auth/
├── crypto_utils.py
├── demo.py
├── requirements.txt
├── test_crypto.py
├── README.md
├── SECURITY.md
└── .gitignore
```

## Setup

Python 3.10 or newer is recommended.

```bash
python -m venv .venv
```

Activate the environment:

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

**Linux/macOS**
```bash
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Run the demonstration

Set a private-key passphrase in your shell. Use a unique, strong passphrase
for your own local test; do not put it in Python source code.

**Windows PowerShell**
```powershell
$env:RSA_PRIVATE_KEY_PASSWORD = "use-a-unique-local-test-passphrase"
python demo.py
```

**Linux/macOS**
```bash
export RSA_PRIVATE_KEY_PASSWORD='use-a-unique-local-test-passphrase'
python demo.py
```

The demo creates `local_keys/` locally. The private key is encrypted and
the directory is excluded from Git by `.gitignore`. Never upload private
keys or real secrets to a public repository.

## Run tests

```bash
python -m unittest -v
```

## Important security notes

- AES-GCM provides confidentiality and integrity. Never reuse a nonce with
  the same AES key. This project generates a fresh random 12-byte nonce.
- Keep the AES key separate from the encrypted data. This demo keeps it in
  memory only; production systems should use a managed key service.
- RSA signatures prove integrity and possession of the signing private key;
  they do not encrypt the message.
- bcrypt is for password storage, not general-purpose data encryption.
- HMAC is a keyed message authentication code, not a password hash or
  digital signature.
- This is an educational implementation, not a production-ready key
  management service. Have a qualified security reviewer assess production use.

## Learning outcomes

After completing this project, you should be able to explain:
1. Symmetric encryption versus asymmetric cryptography.
2. Why authenticated encryption detects ciphertext tampering.
3. How digital signatures are created and verified.
4. Why password hashes use unique salts and adjustable work factors.
5. How HMAC protects message integrity and authenticity.
6. Why secret storage, access control, backup, and rotation matter.

## Author

Add your name, course, and project date here before publishing.
