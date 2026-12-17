import struct
from importlib import import_module
from pathlib import Path

SOC_NAMES = sorted(path.stem for path in Path(__file__).parent.glob("s5e*.py"))

RETURN_ZERO = bytes.fromhex("00 00 80 D2 C0 03 5F D6")
RETURN_ONE = bytes.fromhex("20 00 80 D2 C0 03 5F D6")

def load_patcher(name):
    return import_module(f".{name}", __name__)

def word(data, offset):
    return int.from_bytes(data[offset : offset + 4], "little")

def signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign

def write_u32(data, offset, value):
    struct.pack_into("<I", data, offset, value)

def write_words(data, offset, words):
    for i, word_value in enumerate(words):
        write_u32(data, offset + i * 4, word_value)

def bl(from_addr, to_addr):
    return 0x94000000 | (((to_addr - from_addr) >> 2) & 0x03FFFFFF)

def is_bl(data, offset):
    return word(data, offset) & 0xFC000000 == 0x94000000

def resolve_bl(data, offset):
    if not is_bl(data, offset):
        raise ValueError(f"expected BL at {offset:#x}")
    return offset + signed(word(data, offset) & 0x03FFFFFF, 26) * 4

def called_targets(data):
    return {
        resolve_bl(data, offset)
        for offset in range(0, len(data) - 3, 4)
        if is_bl(data, offset)
    }

def is_prologue(data, offset):
    instruction = word(data, offset) & 0xFFC003FF
    return instruction in (0xA98003FD, 0xD10003FF)

def adrp_add(data, offset):
    adrp = word(data, offset)
    if adrp & 0x9F000000 != 0x90000000:
        return None

    imm = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7FFFF) << 2)
    page = (offset & ~0xFFF) + (signed(imm, 21) << 12)
    for distance in range(4, 17, 4):
        add = word(data, offset + distance)
        if add & 0xFF000000 == 0x91000000 and (add >> 5) & 31 == adrp & 31:
            return page + (((add >> 10) & 0xFFF) << (12 if add & 0x400000 else 0))
    return None

def unique_offset(offsets, description):
    if len(offsets) != 1:
        raise ValueError(f"expected one {description}, found {len(offsets)}")
    return offsets[0]

def find_xref(data, string):
    string_offset = data.find(string)
    if string_offset < 0:
        raise ValueError(f"string not found: {string!r}")
    if data.find(string, string_offset + 1) >= 0:
        raise ValueError(f"expected one copy of {string!r}")

    refs = [
        offset
        for offset in range(0, string_offset & ~3, 4)
        if adrp_add(data, offset) == string_offset
    ]
    return unique_offset(refs, f"xref to {string!r}")
