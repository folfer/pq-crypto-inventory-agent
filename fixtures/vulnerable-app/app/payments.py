"""Payment helpers.

Historically this module used RSA.generate(1024) and MD5 for receipts; both were replaced.
"""
import hashlib

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def merchant_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def encrypt_card_token(public_key, token: bytes) -> bytes:
    return public_key.encrypt(
        token,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def terminal_key():
    return ec.generate_private_key(ec.SECP384R1())


def shared_secret(private_key, peer_public_key):
    return private_key.exchange(ec.ECDH(), peer_public_key)


def ephemeral_x25519():
    return X25519PrivateKey.generate()


def receipt_fingerprint(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def etag(data: bytes) -> str:
    # Not a security use: just an HTTP cache validator.
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def legacy_vault_cipher(key: bytes, iv: bytes):
    return Cipher(algorithms.TripleDES(key), modes.CBC(iv))


def partner_jwt(claims: dict, key) -> str:
    return jwt.encode(claims, key, algorithm="ES256")
