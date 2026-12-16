from soc import SoC, Image

def soc_data():
    return SoC(
        signing_type=0,
        odin=(
            Image("sboot.bin", no_crc=True, split=(
                Image("fwbl1.bin", stage="st1"),
                Image("bl31.bin", update_header=True, no_crc=True),
                Image("bl2.bin", no_crc=True),
                Image("pad.bin", stage=None),
                Image("u-boot.bin", no_crc=True),
                Image("ssp.img", no_crc=True),
                Image("vmm.img", no_crc=True),
                Image("tail.bin", stage=None),
            )),
        )
    )
