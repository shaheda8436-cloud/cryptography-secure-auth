# Security Notes: Secrets, Keys, and Rotation

This document records the security practices demonstrated and the controls
that should be used when adapting the examples.

## 1. Secret storage

- Never hard-code API keys, passwords, AES keys, HMAC secrets, or private keys.
- Never commit secrets, `.env` files, private-key files, backups, or real user data.
- For local development, inject secrets through environment variables or a
  protected local secret store. Environment variables are a convenience, not
  a complete production secrets-management solution.
- In production, prefer a managed secrets manager or hardware-backed key
  management service (KMS/HSM) with identity-based access control.
- Apply least privilege: only the service that needs a key should be able to
  use it. Restrict filesystem permissions and audit access.
- Keep encryption keys separate from the data they protect.
- Do not log plaintext secrets, passwords, private keys, or authentication
  tokens. Redact sensitive fields from logs and error reports.

## 2. AES-256-GCM

- Use a 32-byte key for AES-256.
- Use a fresh, unique 12-byte nonce for every encryption under a given key.
  Nonce reuse with GCM can catastrophically undermine security.
- Store the nonce alongside the ciphertext; the nonce is not secret.
- Preserve the authentication tag (the `cryptography` AESGCM API appends it
  to the ciphertext output).
- Decryption must fail closed if authentication fails. Do not use unauthenticated
  plaintext after an `InvalidTag` error.
- Use associated data (AAD) to authenticate relevant metadata that should not
  be encrypted, such as a record identifier or format version.

## 3. RSA keys and signatures

- The private key must remain confidential; distribute only the public key.
- This project encrypts the private PEM file with a passphrase. Protect the
  passphrase separately from the key file.
- Use RSA-PSS with SHA-256 for signatures; do not invent your own signature
  scheme or use textbook/raw RSA.
- Validate public-key trust and identity through an authenticated distribution
  process. A public key supplied by an untrusted party is not automatically
  trustworthy.
- Plan for migration to stronger or newer algorithms as organizational
  requirements and cryptographic guidance evolve.

## 4. Password hashing

- Store bcrypt hashes, never plaintext passwords.
- bcrypt generates and embeds a unique salt in the encoded hash.
- Choose a work factor by benchmarking on the target system. It should make
  verification deliberately expensive while keeping legitimate logins usable.
  Revisit the factor as hardware improves.
- The demo uses 12 rounds as an illustrative starting point, not a universal
  setting. Follow current platform guidance and monitor authentication latency.
- Apply rate limiting, account protections, and secure password-reset flows
  around the hashing function. Hashing alone does not prevent online guessing.
- Never use a fast general-purpose hash such as plain SHA-256 for password
  storage.

## 5. HMAC

- Use a cryptographically random secret with sufficient entropy.
- Keep the HMAC secret private and distribute it only to trusted systems that
  need to create or verify message authentication codes.
- Compare MACs using a constant-time comparison function.
- Include an unambiguous message format and relevant context/version fields
  in the authenticated message to avoid interpretation ambiguity.

## 6. Key rotation lifecycle

1. **Inventory:** identify each key, owner, purpose, algorithm, creation date,
   consumers, and data protected.
2. **Create:** generate a replacement key in the approved KMS/secret manager.
3. **Distribute:** grant the new key to authorized services using secure,
   authenticated access controls.
4. **Transition:** support a controlled overlap period. Encrypt/sign new data
   with the new key; retain old keys only as needed to decrypt/verify existing
   data.
5. **Re-encrypt or re-sign:** where required, migrate stored data and signatures
   according to a documented plan.
6. **Revoke:** disable and retire the old key after confirming dependencies
   have migrated.
7. **Audit:** record rotation, access, failures, and approvals without logging
   key material.

For compromised keys, follow the incident-response process immediately;
do not wait for the normal rotation schedule.

## 7. Limitations

This repository is an educational demonstration. It does not implement a
production KMS, distributed key lifecycle, certificate authority, identity
management, backup/recovery controls, or deployment hardening. Do not use
the demo's in-memory keys or local files as a production key-management design.
