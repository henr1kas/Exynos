from helpers import Image, SoC

def soc_data():
    return SoC(
        signing_type=0,
        odin=(
            Image("cm.bin", no_crc=True),
            Image("sboot.bin", no_crc=True, split=(
                Image("fwbl1.bin", is_stage1=True),
                Image("bl31.bin", update_header=True, no_crc=True),
                Image("bl2.bin", no_crc=True),
                Image("pad.bin", unsigned=True),
                Image("u-boot.bin", no_crc=True),
                Image("ssp.img", no_crc=True),
                Image("tail.bin", unsigned=True),
            )),
            Image("modem.bin", no_crc=True, split=(
                Image("TOC.bin", unsigned=True),
                Image("BOOT.bin", no_crc=True),
                Image("pad.bin", unsigned=True),
                Image("MAIN.bin", no_crc=True),
                Image("tail.bin", unsigned=True),
            )),
            Image("HERO2LTE_EUR_OPEN_HIDDEN45M.pit", no_crc=True),
        )
    )
