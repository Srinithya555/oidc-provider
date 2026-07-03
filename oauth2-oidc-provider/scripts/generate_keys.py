"""
Generates an RSA keypair for signing OIDC tokens.

Run once before starting the server:
    python scripts/generate_keys.py
"""
import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYS_DIR = os.path.join(BASE_DIR, "keys")

def main():
    os.makedirs(KEYS_DIR, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    private_path = os.path.join(KEYS_DIR, "private_key.pem")
    with open(private_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    os.chmod(private_path, 0o600)  # restrict private key permissions

    public_path = os.path.join(KEYS_DIR, "public_key.pem")
    with open(public_path, "wb") as f:
        f.write(private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    print(f"Generated keypair:\n  {private_path} (0600)\n  {public_path}")

if __name__ == "__main__":
    main()
