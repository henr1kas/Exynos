import keystorage
from patch import RETURN_ZERO, find_xref

# offsets S908B GZH3

def patch_cm_otp_write_otp_tune(data):
    cm_otp_write_otp_tune = find_xref(data, b"[OTP] OTP_TUNE program start\n\0") - 0x10
    print(f"cm_otp_write_otp_tune: {cm_otp_write_otp_tune:#x}")
    data[cm_otp_write_otp_tune : cm_otp_write_otp_tune + len(RETURN_ZERO)] = RETURN_ZERO

def patch_get_fmm_data(data):
    get_fmm_data = find_xref(data, b"[FMM] Set RPMB Default info to 512\n\0") - 0x2C
    print(f"get_fmm_data: {get_fmm_data:#x}")
    data[get_fmm_data : get_fmm_data + len(RETURN_ZERO)] = RETURN_ZERO

def patch_set_warranty_void_bit_reason(data):
    set_warranty_void_bit_reason = find_xref(data, b"CURRENT BINARY: Samsung Official\n\0") - 0x264
    print(f"set_warranty_void_bit_reason: {set_warranty_void_bit_reason:#x}")
    data[set_warranty_void_bit_reason : set_warranty_void_bit_reason + len(RETURN_ZERO)] = RETURN_ZERO

def patch_set_warrant_bit(data):
    set_warrant_bit = find_xref(data, b"[EFUSE] Set warranty bit(0x%llx)\n\0") - 0x58
    print(f"set_warrant_bit: {set_warrant_bit:#x}")
    data[set_warrant_bit : set_warrant_bit + len(RETURN_ZERO)] = RETURN_ZERO

def patch_read_dmc_rpmb(data):
    read_dmc_rpmb = find_xref(data, b"%s : all zero\n\0") - 0xB4
    print(f"read_dmc_rpmb: {read_dmc_rpmb:#x}")
    data[read_dmc_rpmb : read_dmc_rpmb + len(RETURN_ZERO)] = RETURN_ZERO

def patch_keystorage_avb_keys(data, key):
    for slot, meta in enumerate(data.header.key_meta[:data.header.key_count]):
        if meta.sign_type == 0xff:
            data.set_pubkey(slot, key)

def run(keys_dir, work_dir):
    output_bootload = work_dir / "sboot" / "bootload.bin"
    output_keystorage = work_dir / "keystorage" / "keystorage.bin"
    data = bytearray(output_bootload.read_bytes())

    patch_cm_otp_write_otp_tune(data)
    patch_get_fmm_data(data)
    patch_set_warranty_void_bit_reason(data)
    patch_set_warrant_bit(data)
    patch_read_dmc_rpmb(data)

    output_bootload.write_bytes(data)

    avb_pubkey = (keys_dir / "avb.pubkey").read_bytes()
    image = keystorage.load(output_keystorage)
    patch_keystorage_avb_keys(image, avb_pubkey)
    image.save(output_keystorage)
