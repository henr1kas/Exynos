import struct

from helpers import get_efuse_data
from patch import RETURN_ZERO, find_xref, write_u32, write_words

should_fuse_key = False # Burns BOOT_KEY once after UFS boot into ODIN MODE.

def patch_initialize_efuse_data(data): # these patches should be moved to el3_mon?
    nantirbk = find_xref(data, b"nantirbk0 mismatch!(%d vs %d), updating...\n\0")
    print(f"nantirbk: {nantirbk:#x}")
    write_u32(data, nantirbk - 0x80, 0x52800000) # etc_market 0
    write_u32(data, nantirbk - 0x70, 0x52800020) # etc_development 1
    write_u32(data, nantirbk - 0x40, 0x52800000) # commercial_bit 0
    write_u32(data, nantirbk - 0x30, 0x52800020) # test_bit 1
    write_u32(data, nantirbk - 0x20, 0x52800000) # warranty_bit 0

def patch_set_warranty_void_bit_reason(data):
    set_warranty_void_bit_reason = find_xref(data, b"%s : no reason\n\0") + 0x18
    print(f"set_warranty_void_bit_reason: {set_warranty_void_bit_reason:#x}")
    data[set_warranty_void_bit_reason : set_warranty_void_bit_reason + len(RETURN_ZERO)] = RETURN_ZERO

# TODO: inspect "Forced Enable KAP" fuses, enable uart 619k spoof

def patch_fuse_boot_key(data, keys_dir):
    odin_useless_func = find_xref(data, b"ODIN MODE\0") - 0x5C
    print("WARNING: patching for burning BOOT_KEY!")

    payload = [
        0xA9BF57F4,  # stp x20, x21, [sp, #-0x10]!
        0x10000255,  # adr x21, key (PC + 0x48)
        0x52800214,  # mov w20, #0x10
        0x180001E0,  # loop: ldr w0, smc_id
        0x28C10EA1,  # ldp w1, w3, [x21], #8
        0x2A1403E2,  # mov w2, w20
        0xD5033F9F,  # dsb sy
        0xD4000003,  # smc #0
        0x11000694,  # add w20, w20, #1
        0x3617FF54,  # tbz w20, #2, loop
        0x18000100,  # ldr w0, smc_id
        0xAA1F03E1,  # mov x1, xzr
        0x52800022,  # mov w2, #1
        0xAA1F03E3,  # mov x3, xzr
        0xD5033F9F,  # dsb sy
        0xD4000003,  # smc #0
        0xA8C157F4,  # ldp x20, x21, [sp], #0x10
        0xD65F03C0,  # ret
        0xC2001014,  # smc_id literal
    ]
    payload.extend(struct.unpack("<8I", get_efuse_data(0, keys_dir)))
    write_words(data, odin_useless_func, payload)

def run(keys_dir, work_dir):
    uboot = work_dir / "sboot" / "u-boot.bin"
    data = bytearray(uboot.read_bytes())

    patch_initialize_efuse_data(data)
    patch_set_warranty_void_bit_reason(data)
    if should_fuse_key:
        patch_fuse_boot_key(data, keys_dir)

    uboot.write_bytes(data)
