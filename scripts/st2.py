#!/usr/bin/env python3

import ctypes
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

def get_target_boundary(data):
    if len(data) >= 0x40 and data[-0x40:-0x3c] == b"AVBf":
        end = struct.unpack_from(">Q", data, -0x40 + 12)[0]
        if not 0 < end <= len(data) - 0x40:
            raise ValueError(f"Invalid AVB image size: {end:#x}")
        return end
    return len(data)

class ST2RSA(ctypes.LittleEndianStructure):
    _layout_ = "ms"
    _pack_ = 1
    _fields_ = [
        ("rb_count",  ctypes.c_uint32),
        ("sign_type", ctypes.c_uint32),
        ("key_type",  ctypes.c_uint32),
        ("key_index", ctypes.c_uint32),
        ("signature", ctypes.c_uint8 * 0x100),
    ]

    @staticmethod
    def public_key(blob):
        n = int.from_bytes(blob[4:260], "little")
        e = int.from_bytes(blob[264:268], "little")
        return rsa.RSAPublicNumbers(e, n).public_key()

    def verify(self, key, body):
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        key.verify(bytes(self.signature)[::-1], body, pss, hashes.SHA256())


class ST2ECDSA(ctypes.LittleEndianStructure):
    _layout_ = "ms"
    _pack_ = 1
    _fields_ = [
        ("rb_count",  ctypes.c_uint32),
        ("sign_type", ctypes.c_uint32),
        ("key_type",  ctypes.c_uint32),
        ("key_index", ctypes.c_uint32),
        ("signature", ctypes.c_uint8 * 136),
        ("padding",   ctypes.c_uint8 * 376)
    ]

    @staticmethod
    def public_key(blob):
        x = int.from_bytes(blob[:68], "big")
        y = int.from_bytes(blob[68:136], "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP384R1()).public_key()

    def verify(self, key, body):
        r = int.from_bytes(self.signature[:68], "big")
        s = int.from_bytes(self.signature[68:], "big")
        key.verify(utils.encode_dss_signature(r, s), body, ec.ECDSA(hashes.SHA512()))
