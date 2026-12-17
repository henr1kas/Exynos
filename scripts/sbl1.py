#!/usr/bin/env python3

import ctypes
import struct

def load_sbl1_footer(data):
    size = int.from_bytes(data[:4], "little") * 512
    if not 1048 <= size <= len(data):
        raise ValueError(f"Invalid BL1 size: {size:#x}")
    if size >= 2376 and struct.unpack_from("<I", data, size - 0x930)[0] == 5:
        return SBL1ECDSA(size).from_buffer_copy(data)
    return SBL1RSA(size).from_buffer_copy(data)

def SBL1RSA(image_size, version=None):
    if image_size < 1048:
        raise ValueError(f"Invalid BL1 size: {image_size:#x}")
    if version not in (None, 3, 4):
        raise ValueError(f"Unsupported BL1 CodeSigner version: {version}")
    if version is None:
        def layout(data, offset):
            if offset < 0 or offset + image_size > len(data):
                raise ValueError("Invalid BL1 buffer size or offset")
            detected, = struct.unpack_from("<I", data, offset + image_size - 0x400)
            return SBL1RSA(image_size, detected)

        class AutoRSA(SBL1RSA(image_size, 4)):
            @staticmethod
            def from_buffer(data, offset=0):
                return layout(data, offset).from_buffer(data, offset)

            @staticmethod
            def from_buffer_copy(data, offset=0):
                return layout(data, offset).from_buffer_copy(data, offset)

        return AutoRSA

    metadata = [
        ("key_index",          ctypes.c_uint32),
        ("description",        ctypes.c_char * 0x1C),
    ] if version == 3 else [
        ("debug_certificate",  ctypes.c_uint8 * 0x1C),
        ("key_index",          ctypes.c_uint32),
    ]

    class _SBL1RSA(ctypes.LittleEndianStructure):
        _layout_ = "ms"
        _pack_ = 1
        _fields_ = [
            # Header
            ("num_of_sector",      ctypes.c_uint32),
            ("checksum",           ctypes.c_uint32),
            ("en_addr",            ctypes.c_uint32),
            ("en_size",            ctypes.c_uint32),
            # BL1
            ("image",              ctypes.c_uint8 * (image_size - 1048)),
            # BL1 info
            ("soc_info",           ctypes.c_uint8 * 8),
            # CodeSigner V3/V4
            ("codesigner_version", ctypes.c_uint32),
            ("ap_info",            ctypes.c_char * 4),
            ("time",               ctypes.c_uint64),
            ("rb_count",           ctypes.c_uint32),
            ("signing_type",       ctypes.c_uint32),
            *metadata,
            ("st2_publickey",      ctypes.c_uint8 * 0x10C),
            ("func_ptr",           ctypes.c_uint8 * 0x80),
            ("major_id",           ctypes.c_uint16),
            ("minor_id",           ctypes.c_uint16),
            ("reserved",           ctypes.c_uint8 * 0x8),
            ("st1_publickey",      ctypes.c_uint8 * 0x10C),
            ("hmac",               ctypes.c_uint8 * 0x20),
            ("signature_size",     ctypes.c_uint32),
            ("signature",          ctypes.c_uint8 * 0x100),
        ]
    return _SBL1RSA

def SBL1ECDSA(image_size):
    class _SBL1ECDSA(ctypes.LittleEndianStructure):
        _layout_ = "ms"
        _pack_ = 1
        _fields_ = [
            # Header
            ("num_of_sector",      ctypes.c_uint32),
            ("checksum",           ctypes.c_uint32),
            ("en_addr",            ctypes.c_uint32),
            ("en_size",            ctypes.c_uint32),
            # BL1
            ("image",              ctypes.c_uint8 * (image_size - 2376)),
            # BL1 info
            ("soc_info",           ctypes.c_uint8 * 8),
            # CodeSigner V5
            ("codesigner_version", ctypes.c_uint32),
            ("ap_info",            ctypes.c_char * 4),
            ("time",               ctypes.c_uint64),
            ("rb_count",           ctypes.c_uint32),
            ("signing_type",       ctypes.c_uint32),
            ("description",        ctypes.c_char * 36),
            ("key_index",          ctypes.c_uint32),
            ("debug_certificate",  ctypes.c_uint8 * 0x1C),
            ("st2_key_tee",        ctypes.c_uint8 * 524),
            ("st2_key_ree",        ctypes.c_uint8 * 524),
            ("func_ptr",           ctypes.c_uint8 * 128),
            ("major_id",           ctypes.c_uint16),
            ("minor_id",           ctypes.c_uint16),
            ("reserved",           ctypes.c_uint8 * 0x8),
            ("st1_publickey",      ctypes.c_uint8 * 524),
            ("hmac",               ctypes.c_uint8 * 0x20),
            ("signature_size",     ctypes.c_uint32),
            ("signature",          ctypes.c_uint8 * 136),
            ("padding",            ctypes.c_uint8 * 376),
        ]
    return _SBL1ECDSA
