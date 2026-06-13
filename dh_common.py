"""
dh_common.py
Helper functions for:
  - ECDH (Elliptic Curve Diffie-Hellman) -> represents "DH using ECC"
  - Classic finite-field Diffie-Hellman   -> represents "DH using RSA" family
    (same modular-exponentiation math as RSA, key sizes 1024/2048/3072)

Also includes AES-GCM encrypt/decrypt of the derived shared key,
used to protect the MQTT payload.
"""

import os
from cryptography.hazmat.primitives.asymmetric import ec, dh
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ---- 3 key sizes for ECC-based DH ----
ECC_CURVES = {
    "ECC-192": ec.SECP192R1(),
    "ECC-256": ec.SECP256R1(),
    "ECC-384": ec.SECP384R1(),
}

# ---- 3 key sizes for classic (RSA-family) DH ----
DH_KEYSIZES = {
    "DH-1024": 1024,
    "DH-2048": 2048,
    "DH-3072": 3072,
}


def gen_dh_params(key_size):
    """Generate DH domain parameters once (reused for all samples)."""
    return dh.generate_parameters(generator=2, key_size=key_size)


# ---------------- ECDH ----------------
def ecdh_keypair(curve):
    priv = ec.generate_private_key(curve)
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return priv, pub_bytes


def ecdh_load_peer(curve, peer_bytes):
    return ec.EllipticCurvePublicKey.from_encoded_point(curve, peer_bytes)


def ecdh_exchange(priv, peer_pub):
    return priv.exchange(ec.ECDH(), peer_pub)


# ---------------- Classic DH ----------------
def dh_keypair(params):
    priv = params.generate_private_key()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub_bytes


def dh_load_peer(peer_bytes):
    return serialization.load_der_public_key(peer_bytes)


def dh_exchange(priv, peer_pub):
    return priv.exchange(peer_pub)


# ---------------- Symmetric layer (derived key -> AES-GCM) ----------------
def derive_aes_key(shared_secret):
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"case5-dh-mqtt"
    ).derive(shared_secret)


def aes_encrypt(key, plaintext):
    iv = os.urandom(12)
    enc = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
    ct = enc.update(plaintext) + enc.finalize()
    return iv + enc.tag + ct


def aes_decrypt(key, data):
    iv, tag, ct = data[:12], data[12:28], data[28:]
    dec = Cipher(algorithms.AES(key), modes.GCM(iv, tag)).decryptor()
    return dec.update(ct) + dec.finalize()
