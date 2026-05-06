"""
Cryptographic Utility Functions for the Auction System.

All operations use PyCryptodome library.
Covers: RSA key generation, signing/verification, SHA-256 commitment scheme,
        AES-256 audit log encryption/decryption.
"""

import os
import base64
import hashlib
import json

# --- PyCryptodome imports ---
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes


# =============================================================================
# 1. RSA KEY PAIR GENERATION
# =============================================================================

def generate_rsa_keypair():
    """
    Generate an RSA 2048-bit key pair.

    Returns:
        tuple: (private_key_pem: str, public_key_pem: str)
            - private_key_pem: PEM-encoded RSA private key
            - public_key_pem: PEM-encoded RSA public key

    WHY 2048-bit: Provides ~112 bits of security, sufficient for this application.
    RSA keys are used for digital signatures to ensure non-repudiation of bids.
    """
    # Generate a new 2048-bit RSA key pair
    key = RSA.generate(2048)

    # Export the private key in PEM format
    private_key_pem = key.export_key().decode('utf-8')

    # Export the public key in PEM format
    public_key_pem = key.publickey().export_key().decode('utf-8')

    return private_key_pem, public_key_pem


# =============================================================================
# 2. PRIVATE KEY ENCRYPTION / DECRYPTION (Password-based)
# =============================================================================

def encrypt_private_key(private_key_pem, password):
    """
    Encrypt an RSA private key using the user's password.

    Process:
    1. Generate a random 16-byte salt
    2. Derive a 32-byte AES key from the password using PBKDF2 (100,000 iterations)
    3. Encrypt the private key with AES-256-CBC
    4. Prepend salt + IV to the ciphertext

    Args:
        private_key_pem (str): PEM-encoded RSA private key
        password (str): User's password

    Returns:
        str: Base64-encoded encrypted private key (salt + iv + ciphertext)

    WHY PBKDF2: Slow key derivation function that makes brute-force attacks on the
    password computationally expensive. 100k iterations is a good balance of security
    and performance.
    """
    # Generate random salt for PBKDF2 key derivation
    salt = get_random_bytes(16)

    # Derive a 32-byte (256-bit) AES key from the password
    # PBKDF2 with 100,000 iterations makes brute-force attacks impractical
    aes_key = PBKDF2(password.encode('utf-8'), salt, dkLen=32, count=100000)

    # Generate random initialization vector for AES-CBC
    iv = get_random_bytes(16)

    # Create AES cipher in CBC mode
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)

    # Pad the private key to be a multiple of 16 bytes (AES block size)
    data = private_key_pem.encode('utf-8')
    padding_len = 16 - (len(data) % 16)
    data += bytes([padding_len]) * padding_len

    # Encrypt the padded private key
    ciphertext = cipher.encrypt(data)

    # Combine salt + IV + ciphertext and base64 encode
    encrypted = base64.b64encode(salt + iv + ciphertext).decode('utf-8')

    return encrypted


def decrypt_private_key(encrypted_b64, password):
    """
    Decrypt an RSA private key using the user's password.

    Process:
    1. Base64 decode, extract salt (first 16 bytes) and IV (next 16 bytes)
    2. Derive AES key from password using same PBKDF2 parameters
    3. Decrypt with AES-256-CBC
    4. Remove PKCS7 padding

    Args:
        encrypted_b64 (str): Base64-encoded encrypted private key
        password (str): User's password

    Returns:
        str: PEM-encoded RSA private key

    Raises:
        ValueError: If the password is wrong (padding will be invalid)
    """
    # Decode from base64
    raw = base64.b64decode(encrypted_b64)

    # Extract salt (first 16 bytes), IV (next 16 bytes), ciphertext (rest)
    salt = raw[:16]
    iv = raw[16:32]
    ciphertext = raw[32:]

    # Derive the same AES key using the same salt and iteration count
    aes_key = PBKDF2(password.encode('utf-8'), salt, dkLen=32, count=100000)

    # Decrypt using AES-CBC
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    padded_data = cipher.decrypt(ciphertext)

    # Remove PKCS7 padding
    padding_len = padded_data[-1]
    data = padded_data[:-padding_len]

    return data.decode('utf-8')


# =============================================================================
# 3. COMMITMENT SCHEME (SHA-256 Hash Commitment)
# =============================================================================

def generate_nonce():
    """
    Generate a cryptographically secure random 32-byte nonce.

    Returns:
        str: 64-character hex string representing 32 random bytes

    WHY 32 bytes: Provides 256 bits of randomness, making it computationally
    infeasible for anyone to guess the nonce and reverse-engineer the bid amount
    from the commitment hash.
    """
    return get_random_bytes(32).hex()


def compute_commitment(bid_amount, nonce_hex):
    """
    Compute a SHA-256 commitment hash for a bid.

    commitment_hash = SHA-256(bid_amount_string + nonce_hex)

    This implements the "commit" phase of a hash commitment scheme:
    - The bidder commits to their bid amount without revealing it
    - The hash is binding: the bidder cannot change their bid later
    - The hash is hiding: nobody can determine the bid amount from the hash alone
      (because of the random nonce)

    Args:
        bid_amount (float|str): The actual bid amount
        nonce_hex (str): 64-character hex nonce

    Returns:
        str: 64-character SHA-256 hex digest

    WHY SHA-256: Cryptographically secure hash function. Pre-image resistance
    means nobody can determine bid_amount from the hash. Collision resistance
    means two different bids won't produce the same hash.
    """
    # Normalize bid amount to exactly 2 decimal places for consistent hashing
    # This ensures float(500) -> "500.00" and float(500.0) -> "500.00"
    # Without normalization, str(500) vs str(500.0) would produce different hashes
    normalized_amount = f"{float(bid_amount):.2f}"
    message = normalized_amount + nonce_hex

    # Compute SHA-256 hash
    commitment = hashlib.sha256(message.encode('utf-8')).hexdigest()

    return commitment


def verify_commitment(bid_amount, nonce_hex, expected_hash):
    """
    Verify that a revealed bid matches its commitment hash.

    Recomputes SHA-256(bid_amount + nonce) and compares with the stored hash.

    Args:
        bid_amount (float|str): The revealed bid amount
        nonce_hex (str): The nonce used during commitment
        expected_hash (str): The stored commitment hash

    Returns:
        bool: True if the bid matches the commitment, False otherwise

    If False: The bidder tried to change their bid after committing — CHEATING!
    """
    # Recompute the hash with the revealed bid amount and stored nonce
    recomputed = compute_commitment(bid_amount, nonce_hex)

    # Compare with the stored commitment hash
    return recomputed == expected_hash


# =============================================================================
# 4. RSA DIGITAL SIGNATURES
# =============================================================================

def sign_commitment(private_key_pem, commitment_hash):
    """
    Sign a commitment hash using the bidder's RSA private key.

    Process:
    1. Import the RSA private key from PEM
    2. Create SHA-256 hash object of the commitment hash string
    3. Sign using PKCS#1 v1.5 signature scheme

    Args:
        private_key_pem (str): PEM-encoded RSA private key
        commitment_hash (str): The SHA-256 commitment hash to sign

    Returns:
        str: Base64-encoded RSA signature

    WHY sign the commitment: Provides non-repudiation — the bidder cannot deny
    they made this specific bid. Also prevents the auctioneer from tampering with
    stored commitments, because the signature would no longer verify.
    """
    # Import the RSA private key
    private_key = RSA.import_key(private_key_pem)

    # Create a SHA-256 hash of the commitment hash string
    h = SHA256.new(commitment_hash.encode('utf-8'))

    # Sign the hash using PKCS#1 v1.5
    signature_bytes = pkcs1_15.new(private_key).sign(h)

    # Base64 encode the signature for storage/transmission
    return base64.b64encode(signature_bytes).decode('utf-8')


def verify_signature(public_key_pem, commitment_hash, signature_b64):
    """
    Verify an RSA signature on a commitment hash.

    Process:
    1. Import the RSA public key from PEM
    2. Base64-decode the signature
    3. Verify using PKCS#1 v1.5 against SHA-256 hash of commitment

    Args:
        public_key_pem (str): PEM-encoded RSA public key of the bidder
        commitment_hash (str): The commitment hash that was signed
        signature_b64 (str): Base64-encoded RSA signature

    Returns:
        bool: True if signature is valid, False if verification fails

    If False: Either the auctioneer tampered with the commitment, or someone
    forged a bid — TAMPERING DETECTED!
    """
    try:
        # Import the RSA public key
        public_key = RSA.import_key(public_key_pem)

        # Create SHA-256 hash of the commitment hash string
        h = SHA256.new(commitment_hash.encode('utf-8'))

        # Decode the base64 signature
        signature_bytes = base64.b64decode(signature_b64)

        # Verify the signature — raises ValueError if invalid
        pkcs1_15.new(public_key).verify(h, signature_bytes)

        return True
    except (ValueError, TypeError):
        # Signature verification failed
        return False


# =============================================================================
# 5. AES-256 ENCRYPTED AUDIT LOG
# =============================================================================

# Default master password for demo — in production this would be securely configured
AUDIT_MASTER_PASSWORD = "admin_master_key_2024"


def encrypt_audit_entry(plaintext, master_password=None):
    """
    Encrypt an audit log entry using AES-256-CBC.

    Process:
    1. Derive AES-256 key from master password using PBKDF2
    2. Generate random 16-byte IV
    3. Pad plaintext with PKCS7 padding
    4. Encrypt with AES-256-CBC
    5. Prepend salt + IV to ciphertext, base64 encode

    Args:
        plaintext (str): The audit log entry to encrypt
        master_password (str): Admin master password for key derivation

    Returns:
        str: Base64-encoded encrypted entry (salt + iv + ciphertext)

    WHY AES-256-CBC: Industry-standard symmetric encryption. CBC mode provides
    semantic security (identical plaintexts produce different ciphertexts due to
    random IV). 256-bit key provides very high security margin.
    """
    if master_password is None:
        master_password = AUDIT_MASTER_PASSWORD

    # Generate random salt for key derivation
    salt = get_random_bytes(16)

    # Derive 32-byte AES key from master password using PBKDF2
    aes_key = PBKDF2(master_password.encode('utf-8'), salt, dkLen=32, count=100000)

    # Generate random IV for CBC mode
    iv = get_random_bytes(16)

    # PKCS7 padding
    data = plaintext.encode('utf-8')
    padding_len = 16 - (len(data) % 16)
    data += bytes([padding_len]) * padding_len

    # Encrypt with AES-256-CBC
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(data)

    # Combine salt + IV + ciphertext and base64 encode
    return base64.b64encode(salt + iv + ciphertext).decode('utf-8')


def decrypt_audit_entry(encrypted_b64, master_password=None):
    """
    Decrypt an audit log entry using AES-256-CBC.

    Args:
        encrypted_b64 (str): Base64-encoded encrypted entry
        master_password (str): Admin master password

    Returns:
        str: Decrypted plaintext audit log entry

    Raises:
        ValueError: If the master password is incorrect
    """
    if master_password is None:
        master_password = AUDIT_MASTER_PASSWORD

    try:
        # Decode from base64
        raw = base64.b64decode(encrypted_b64)

        # Extract salt, IV, ciphertext
        salt = raw[:16]
        iv = raw[16:32]
        ciphertext = raw[32:]

        # Derive the same AES key
        aes_key = PBKDF2(master_password.encode('utf-8'), salt, dkLen=32, count=100000)

        # Decrypt
        cipher = AES.new(aes_key, AES.MODE_CBC, iv)
        padded_data = cipher.decrypt(ciphertext)

        # Remove PKCS7 padding
        padding_len = padded_data[-1]
        if padding_len > 16 or padding_len == 0:
            raise ValueError("Invalid padding — wrong password?")
        data = padded_data[:-padding_len]

        return data.decode('utf-8')
    except Exception as e:
        raise ValueError(f"Decryption failed — wrong master password? ({str(e)})")
