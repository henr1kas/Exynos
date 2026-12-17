import hashlib
import hmac
import struct
from collections.abc import Callable
from ctypes import LittleEndianStructure, c_char, c_uint8, c_uint16, c_uint32, c_uint64
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

@dataclass(frozen=True)
class Image:
    name: str
    is_stage1: bool = False
    unsigned: bool = False
    update_header: bool = False
    no_crc: bool = False
    ree: bool = False
    split: tuple["Image", ...] = ()
    crypt: Callable[[Path, bool], None] | None = None

@dataclass(frozen=True)
class SoC:
    signing_type: int
    odin: tuple[Image, ...]

class _Packed(LittleEndianStructure):
    _layout_ = "ms"
    _pack_ = 1

class SignerInfo(_Packed):
    _fields_ = [
        ("SignSystemRevision", c_char * 16),
        ("QuickBuildId",       c_char * 16),  # R suffix indicates a release
        ("VersionName",        c_char * 32),
        ("BuildTime",          c_char * 16),
        ("ModelName",          c_char * 32),
        ("SystemRPValue",      c_char * 16),
        ("KernelRPValue",      c_char * 16),
        ("BuildVarient",       c_char * 4),  # usr or eng
        ("KillSwitchMagic",    c_char * 4),  # frp, ral or NONE
        ("FactoryBuild",       c_char * 4),  # fac or mrk
        ("BinaryName",         c_char * 16),
        ("SystemQuickBuildId", c_char * 16),
        ("VendorQuickBuildId", c_char * 16),
        ("Reserve",            c_char * 52),
    ]

_RSA_FOOTER_SIZE = 0x400
_ECDSA_FOOTER_SIZE = 0x930
_RSA_OVERHEAD = 16 + 8 + _RSA_FOOTER_SIZE
_ECDSA_OVERHEAD = 16 + 8 + _ECDSA_FOOTER_SIZE

_RSA_SIGNATURE = [("signature", c_uint8 * 0x100)]
_ECDSA_SIGNATURE = [
    ("signature", c_uint8 * 136),
    ("padding",   c_uint8 * 376),
]

def _bl1_fields(payload_size, key_type, metadata):
    return [
        ("num_of_sector",      c_uint32),
        ("checksum",           c_uint32),
        ("en_addr",            c_uint32),
        ("en_size",            c_uint32),
        ("image",              c_uint8 * payload_size),
        ("soc_info",           c_uint8 * 8),
        ("codesigner_version", c_uint32),
        ("ap_info",            c_char * 4),
        ("time",               c_uint64),
        ("rb_count",           c_uint32),
        ("signing_type",       c_uint32),
        *metadata,
        ("func_ptr",           c_uint8 * 0x80),
        ("major_id",           c_uint16),
        ("minor_id",           c_uint16),
        ("reserved",           c_uint8 * 0x8),
        ("st1_publickey",      key_type),
        ("hmac",               c_uint8 * 0x20),
        ("signature_size",     c_uint32),
    ]

def load_sbl1_footer(data):
    size = int.from_bytes(data[:4], "little") * 512
    if not _RSA_OVERHEAD <= size <= len(data):
        raise ValueError(f"Invalid BL1 size: {size:#x}")
    if size >= _ECDSA_OVERHEAD and struct.unpack_from("<I", data, size - _ECDSA_FOOTER_SIZE)[0] == 5:
        return SBL1ECDSA(size).from_buffer_copy(data)
    return _rsa_layout(data, size).from_buffer_copy(data)

def _rsa_layout(data, size, offset=0):
    if offset < 0 or offset + size > len(data):
        raise ValueError("Invalid BL1 buffer size or offset")
    version, = struct.unpack_from("<I", data, offset + size - _RSA_FOOTER_SIZE)
    return SBL1RSA(size, version)

def SBL1RSA(image_size, version=None):
    if image_size < _RSA_OVERHEAD:
        raise ValueError(f"Invalid BL1 size: {image_size:#x}")
    if version not in (None, 3, 4):
        raise ValueError(f"Unsupported BL1 CodeSigner version: {version}")
    if version is None:
        class AutoRSA(SBL1RSA(image_size, 4)):
            @staticmethod
            def from_buffer(data, offset=0):
                return _rsa_layout(data, image_size, offset).from_buffer(data, offset)

            @staticmethod
            def from_buffer_copy(data, offset=0):
                return _rsa_layout(data, image_size, offset).from_buffer_copy(data, offset)

        return AutoRSA

    key_type = c_uint8 * 0x10C
    metadata = [
        ("key_index",          c_uint32),
        ("description",        c_char * 0x1C),
    ] if version == 3 else [
        ("debug_certificate",  c_uint8 * 0x1C),
        ("key_index",          c_uint32),
    ]
    metadata.append(("st2_publickey", key_type))

    class _SBL1RSA(_Packed):
        _fields_ = _bl1_fields(image_size - _RSA_OVERHEAD, key_type, metadata) + _RSA_SIGNATURE
    return _SBL1RSA

def SBL1ECDSA(image_size):
    if image_size < _ECDSA_OVERHEAD:
        raise ValueError(f"Invalid BL1 size: {image_size:#x}")
    key_type = c_uint8 * 524
    metadata = [
        ("description",        c_char * 36),
        ("key_index",          c_uint32),
        ("debug_certificate",  c_uint8 * 0x1C),
        ("st2_key_tee",        key_type),
        ("st2_key_ree",        key_type),
    ]

    class _SBL1ECDSA(_Packed):
        _fields_ = _bl1_fields(image_size - _ECDSA_OVERHEAD, key_type, metadata) + _ECDSA_SIGNATURE
    return _SBL1ECDSA

def get_target_boundary(data):
    if len(data) >= 0x40 and data[-0x40:-0x3c] == b"AVBf":
        end = struct.unpack_from(">Q", data, -0x40 + 12)[0]
        if not 0 < end <= len(data) - 0x40:
            raise ValueError(f"Invalid AVB image size: {end:#x}")
        return end
    return len(data)

_ST2_HEADER = [
    ("rb_count",  c_uint32),
    ("sign_type", c_uint32),
    ("key_type",  c_uint32),
    ("key_index", c_uint32),
]

class ST2RSA(_Packed):
    _fields_ = _ST2_HEADER + _RSA_SIGNATURE

    @staticmethod
    def public_key(blob):
        n = int.from_bytes(blob[4:260], "little")
        e = int.from_bytes(blob[264:268], "little")
        return rsa.RSAPublicNumbers(e, n).public_key()

    def verify(self, key, body):
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        key.verify(bytes(self.signature)[::-1], body, pss, hashes.SHA256())

class ST2ECDSA(_Packed):
    _fields_ = _ST2_HEADER + _ECDSA_SIGNATURE

    @staticmethod
    def public_key(blob):
        x = int.from_bytes(blob[:68], "big")
        y = int.from_bytes(blob[68:136], "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP384R1()).public_key()

    def verify(self, key, body):
        r = int.from_bytes(self.signature[:68], "big")
        s = int.from_bytes(self.signature[68:], "big")
        key.verify(utils.encode_dss_signature(r, s), body, ec.ECDSA(hashes.SHA512()))

RSA_MOD_SIZE = 0x100
RSA_EXP_SIZE = 0x4

def load_private_key(path):
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)

def pubkey_blob(pub, sign_type):
    n = pub.public_numbers()
    if sign_type == 0:
        return struct.pack(
            f"<I{RSA_MOD_SIZE}sI{RSA_EXP_SIZE}s",
            RSA_MOD_SIZE, n.n.to_bytes(RSA_MOD_SIZE, "little"),
            RSA_EXP_SIZE, n.e.to_bytes(RSA_EXP_SIZE, "little"),
        )
    return struct.pack(">20x48s20x48s388x", n.x.to_bytes(48, "big"), n.y.to_bytes(48, "big"))

def st1_hmac(hmac_key, public_blob, sign_type):
    if sign_type == 0:
        return hmac.digest(hmac_key, public_blob, "sha256")
    return hmac.digest(hmac_key, public_blob[:136], "sha512")[:32]

def get_efuse_data(sign_type, keys_dir="keys"):
    if sign_type not in (0, 4):
        raise ValueError(f"Unsupported signing type: {sign_type}")
    keys = Path(keys_dir)
    hmac_key = (keys / "hmac.bin").read_bytes()
    if len(hmac_key) != 32:
        raise ValueError("hmac.bin should be 32 bytes")
    key = load_private_key(keys / str(sign_type) / "st1.pem")
    public_blob = pubkey_blob(key.public_key(), sign_type)
    digest = st1_hmac(hmac_key, public_blob, sign_type)
    return bytes(a ^ b for a, b in zip(digest, hmac_key))

def _aes_cbc(data, key, iv, *, decrypt):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    context = cipher.decryptor() if decrypt else cipher.encryptor()
    return context.update(data) + context.finalize()

def bl31_parts(data, key, iv):
    marker = data.index(b"EBHEEBRS")
    start = marker + 0x20
    expected = data[marker - 0x20:marker]
    blocks = memoryview(data)[start:]
    plain = _aes_cbc(blocks[:len(blocks) // 16 * 16], key, iv, decrypt=True)
    digest = hashlib.sha256()
    for offset in range(0, len(plain), 16):
        digest.update(plain[offset:offset + 16])
        if digest.digest() == expected:
            end = start + offset + 16
            yield start, end, (start, end, marker - 0x20, key, iv)
            return
    raise ValueError("BL31 encrypted area not found")

def el3_parts(data, key, iv):
    header = struct.unpack_from("<Q", data, 4)[0]
    source, destination, start, end = struct.unpack_from("<4I", data, header + 4)
    start, end = start - source, end - destination
    yield start, end, (start, end, header + 20, key, iv)

def cm_parts(data, key, iv):
    offset = 0
    while offset + 0x40 <= len(data) and struct.unpack_from("<I", data, offset)[0] == 0x10ADAB1E:
        size = struct.unpack_from("<I", data, offset + 4)[0]
        if size < 0x40 or offset + size > len(data):
            raise ValueError("Invalid CM record size")
        record = memoryview(data)[offset:offset + size]
        area = None
        if record[0x28]:
            start, end = struct.unpack_from("<2I", record, 0x44)
            material = _aes_cbc(record[0x4C:0x7C], key, iv, decrypt=True)
            record_iv = bytes(a ^ b for a, b in zip(material[32:], record[0xEC:0xFC]))
            area = offset + start, offset + end, offset + 0x7C, material[:32], record_iv
        yield offset, offset + size, area
        offset += size

def crypt_file(parts, key, iv, path, decrypt):
    path = Path(path)
    directory = path.with_suffix("")
    data = bytearray(path.read_bytes())
    layout = list(parts(data, bytes.fromhex(key), bytes.fromhex(iv)))
    if not layout:
        raise ValueError(f"No image pieces found: {path}")
    files = [("head.bin", 0, layout[0][0])]
    files += [(f"{i}.bin", start, end) for i, (start, end, _) in enumerate(layout)]
    files += [("tail.bin", layout[-1][1], len(data))]
    files = [(name, start, end) for name, start, end in files if start < end]
    if not decrypt:
        for name, start, end in files:
            piece = (directory / name).read_bytes()
            if len(piece) != end - start:
                raise ValueError(f"Changed piece size: {directory / name}")
            data[start:end] = piece
    for _, _, area in layout:
        if area is None:
            continue
        start, end, digest_offset, area_key, area_iv = area
        if not 0 <= start < end <= len(data) or (end - start) % 16:
            raise ValueError(f"Invalid AES area: {path}")
        block = memoryview(data)[start:end]
        if not decrypt:
            data[digest_offset:digest_offset + 32] = hashlib.sha256(block).digest()
        data[start:end] = _aes_cbc(block, area_key, area_iv, decrypt=decrypt)
    if decrypt:
        directory.mkdir(exist_ok=True)
        for name, start, end in files:
            (directory / name).write_bytes(memoryview(data)[start:end])
    else:
        path.write_bytes(data)
