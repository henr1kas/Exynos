import keystorage
from patch import RETURN_ZERO, find_xref

FUNCTION_START = bytes.fromhex("7F 23 03 D5")

BOOTLOAD_PARTS = (
    "bootload_part1.bin",
    "spkg1.bin",
    "pad.bin",
    "spkg2.bin",
    "bootload_part2.bin",
)

def patch_cm_otp_write_usb_boot_disable(data):
    cm_otp_write_usb_boot_disable = find_xref(data, b"[OTP] USB_BOOT_DISABLE program start\n\0") - 0x14
    if data[cm_otp_write_usb_boot_disable : cm_otp_write_usb_boot_disable + 4] != FUNCTION_START:
        raise ValueError("cm_otp_write_usb_boot_disable not found")
    print(f"cm_otp_write_usb_boot_disable: {cm_otp_write_usb_boot_disable:#x}")
    data[cm_otp_write_usb_boot_disable : cm_otp_write_usb_boot_disable + len(RETURN_ZERO)] = RETURN_ZERO

def patch_get_fmm_data(data):
    get_fmm_data = find_xref(data, b"[FMM] Set RPMB Default info to 512\n\0") - 0x30
    if data[get_fmm_data : get_fmm_data + 4] != FUNCTION_START:
        raise ValueError("get_fmm_data not found")
    print(f"get_fmm_data: {get_fmm_data:#x}")
    data[get_fmm_data : get_fmm_data + len(RETURN_ZERO)] = RETURN_ZERO

def patch_set_warranty_void_bit_reason(data):
    set_warranty_void_bit_reason = find_xref(data, b"CURRENT BINARY: Samsung Official\n\0") - 0x28C
    if data[set_warranty_void_bit_reason : set_warranty_void_bit_reason + 4] != FUNCTION_START:
        raise ValueError("set_warranty_void_bit_reason not found")
    print(f"set_warranty_void_bit_reason: {set_warranty_void_bit_reason:#x}")
    data[set_warranty_void_bit_reason : set_warranty_void_bit_reason + len(RETURN_ZERO)] = RETURN_ZERO

def patch_set_warrant_bit(data):
    set_warrant_bit = find_xref(data, b"[EFUSE] Set warranty bit(0x%llx)\n\0") - 0x60
    if data[set_warrant_bit : set_warrant_bit + 4] != FUNCTION_START:
        raise ValueError("set_warrant_bit not found")
    print(f"set_warrant_bit: {set_warrant_bit:#x}")
    data[set_warrant_bit : set_warrant_bit + len(RETURN_ZERO)] = RETURN_ZERO

def patch_read_dmc_rpmb(data):
    read_dmc_rpmb = find_xref(data, b"%s : all zero\n\0") - 0xB8
    if data[read_dmc_rpmb : read_dmc_rpmb + 4] != FUNCTION_START:
        raise ValueError("read_dmc_rpmb not found")
    print(f"read_dmc_rpmb: {read_dmc_rpmb:#x}")
    data[read_dmc_rpmb : read_dmc_rpmb + len(RETURN_ZERO)] = RETURN_ZERO

def patch_keystorage_avb_keys(data, key):
    for slot, meta in enumerate(data.header.key_meta[:data.header.key_count]):
        if meta.sign_type == 0xff:
            data.set_pubkey(slot, key)

def run(keys_dir, work_dir):
    sboot_dir = work_dir / "sboot"
    bootloader_dir = sboot_dir / "bootload"
    output_keystorage = work_dir / "keystorage" / "keystorage.bin"

    parts = [(bootloader_dir / name).read_bytes() for name in BOOTLOAD_PARTS]
    data = bytearray(b"".join(parts))

    patch_cm_otp_write_usb_boot_disable(data)
    patch_get_fmm_data(data)
    patch_set_warranty_void_bit_reason(data)
    patch_set_warrant_bit(data)
    try:
        patch_read_dmc_rpmb(data)
    except ValueError:
        print("dmc patch not found. ok if old build")

    offset = 0
    for name, part in zip(BOOTLOAD_PARTS, parts):
        (bootloader_dir / name).write_bytes(data[offset : offset + len(part)])
        offset += len(part)
    (sboot_dir / "bootload.bin").write_bytes(data)

    avb_pubkey = (keys_dir / "avb.pubkey").read_bytes()
    image = keystorage.load(output_keystorage)
    patch_keystorage_avb_keys(image, avb_pubkey)
    image.save(output_keystorage)
