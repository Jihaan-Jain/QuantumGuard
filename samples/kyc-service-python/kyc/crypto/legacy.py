import hashlib
import hmac

from Crypto.Cipher import AES, DES3
from Crypto.PublicKey import RSA as BureauRSA


def bureau_reference_hash(ref: str) -> str:
    # SHA-1 retained for compatibility with the bureau's reference format
    return hashlib.sha1(ref.encode()).hexdigest()


def file_fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def webhook_signature(secret: bytes, body: bytes) -> str:
    return hmac.new(secret, body, hashlib.sha256).hexdigest()


def digest_with(name: str, data: bytes) -> str:
    return hashlib.new(name, data).hexdigest()


def encrypt_legacy_batch(key: bytes, data: bytes) -> bytes:
    cipher = DES3.new(key, DES3.MODE_ECB)
    return cipher.encrypt(data)


def encrypt_record(key: bytes, data: bytes):
    cipher = AES.new(key, AES.MODE_GCM)
    return cipher.encrypt_and_digest(data)


def bureau_keypair():
    return BureauRSA.generate(2048)
