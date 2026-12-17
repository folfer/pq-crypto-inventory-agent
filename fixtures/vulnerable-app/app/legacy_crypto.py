from Crypto.Cipher import DES
from Crypto.PublicKey import DSA, RSA


def old_partner_key():
    return RSA.generate(1024)


def old_archive_cipher(key: bytes):
    return DES.new(key, DES.MODE_ECB)


def old_signing_key():
    return DSA.generate(2048)


def password_digest(password: str) -> str:
    import hashlib
    return hashlib.md5(password.encode()).hexdigest()
