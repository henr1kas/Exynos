import struct

import keystorage
from helpers import get_efuse_data
from patch import RETURN_ONE, RETURN_ZERO, bl, find_xref, write_u32, write_words

should_fuse_key = False # Burns BOOT_KEY once after UFS boot into ODIN MODE.

def patch_check_signature(data): # required because PIT will not load on USB boot with custom st2 key
    check_signature = find_xref(data, b"%s: There is no signature\n\0") - 0xDC
    print(f"check_signature: {check_signature:#x}")
    data[check_signature : check_signature + len(RETURN_ZERO)] = RETURN_ZERO

def patch_prevent_warranty_fuse(data):
    set_warranty_void_bit_reason = find_xref(data, b"%s : invalid value\n\0") + 0x24
    set_warrant_bit = find_xref(data, b"[EFUSE] Set warranty bit(0x%llx)\n\0") - 0x4C
    print(f"set_warranty_void_bit_reason: {set_warranty_void_bit_reason:#x}")
    print(f"set_warrant_bit: {set_warrant_bit:#x}")
    data[set_warranty_void_bit_reason : set_warranty_void_bit_reason + len(RETURN_ZERO)] = RETURN_ZERO
    data[set_warrant_bit : set_warrant_bit + len(RETURN_ZERO)] = RETURN_ZERO

def patch_sbl_check_upload(data):
    sbl_check_upload = find_xref(data, b"sbl_check_upload\0") - 0x24
    print(f"sbl_check_upload: {sbl_check_upload:#x}")
    data[sbl_check_upload : sbl_check_upload + len(RETURN_ONE)] = RETURN_ONE

def patch_fuse_boot_key(data, keys_dir):
    check_signature = find_xref(data, b"%s: There is no signature\n\0") - 0xDC

    rom_key_start_xref = find_xref(data, b"[OTP] ROM_SECURE_BOOT_KEY program start\n\0")
    cm_otp_write_rom_sec_boot_key = rom_key_start_xref - 0x58
    rom_key_selector = rom_key_start_xref + 0x88

    use_key_start_xref = find_xref(data, b"[OTP] USE_ROM_SEC_BOOT_KEY program start\n\0")
    cm_otp_write_use_rom_sec_boot_key = use_key_start_xref - 0x4
    use_key_selector = use_key_start_xref + 0x18

    print(f"check_signature: {check_signature:#x}")
    print(f"cm_otp_write_rom_sec_boot_key: {cm_otp_write_rom_sec_boot_key:#x}")
    print(f"cm_otp_write_use_rom_sec_boot_key: {cm_otp_write_use_rom_sec_boot_key:#x}")
    print("WARNING: patching for burning BOOT_KEY!")

    payload = [
        0xA9BF7BFD,
        0x100000E0,
        0x52800401,
        bl(check_signature + 12, cm_otp_write_rom_sec_boot_key),
        bl(check_signature + 16, cm_otp_write_use_rom_sec_boot_key),
        0xD2800000,
        0xA8C17BFD,
        0xD65F03C0,
    ]

    write_u32(data, rom_key_selector, 0xD28002C1) # write key2
    write_u32(data, use_key_selector, 0xD28002E1) # write use key2

    payload.extend(struct.unpack("<8I", get_efuse_data(4, keys_dir)))
    write_words(data, check_signature, payload)

def patch_keystorage_avb_keys(data, key):
    for slot, meta in enumerate(data.header.key_meta[:data.header.key_count]):
        if meta.sign_type == 0xff:
            data.set_pubkey(slot, key)

def run(keys_dir, work_dir):
    output_bootload = work_dir / "sboot" / "bootload.bin"
    output_keystorage = work_dir / "keystorage" / "keystorage.bin"
    data = bytearray(output_bootload.read_bytes())

    patch_check_signature(data)
    patch_prevent_warranty_fuse(data)
    if should_fuse_key:
        patch_fuse_boot_key(data, keys_dir)
    #patch_sbl_check_upload(data)

    output_bootload.write_bytes(data)

    avb_pubkey = (keys_dir / "avb.pubkey").read_bytes()
    image = keystorage.load(output_keystorage)
    patch_keystorage_avb_keys(image, avb_pubkey)
    image.save(output_keystorage)
