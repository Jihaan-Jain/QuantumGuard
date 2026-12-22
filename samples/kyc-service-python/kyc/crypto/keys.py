"""Key management for KYC document signing."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

KEY_SIZE = 3072


def new_document_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)


def new_device_key():
    return ec.generate_private_key(ec.SECP384R1())


def sign_document(private_key, data: bytes) -> bytes:
    return private_key.sign(
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def load_partner_key(pem: bytes):
    return serialization.load_pem_public_key(pem)
