from soc import SoC, Image

def soc_data():
    return SoC(
        signing_type=0,
        odin=(
            Image("sboot.bin", no_crc=True, split=(
                Image("inner.bin", no_crc=True, split=(
                    Image("fwbl1.bin", stage="st1"),
                    Image("bl31.bin", update_header=True, no_crc=True),
                    Image("bl2.bin", no_crc=True),
                    Image("pad.bin", stage=None),
                    Image("u-boot.bin", no_crc=True),
                    Image("ssp.img", no_crc=True),
                    Image("vmm.img", no_crc=True),
                    Image("tail.bin", stage=None),
                )),
                Image("pad.bin", stage=None),
            )),
            Image("modem.bin", no_crc=True, split=(
                Image("TOC.bin", stage=None),
                Image("ISSW.bin", stage=None),
                Image("CRKC.bin", stage=None),
                Image("X-LOADER.bin", stage=None),
                Image("MEM_INIT.bin", stage=None),
                Image("PWR_MGT.bin", stage=None),
                Image("NORMAL.bin", stage=None),
                Image("SUB_IMAGE.bin", stage=None, split=(
                    Image("TOC.bin", stage=None),
                    Image("boot_a.bin", stage=None),
                    Image("boot_b.bin", stage=None),
                    Image("boot_d.bin", stage=None),
                    Image("iboot_a.bin", stage=None),
                    Image("iboot_b.bin", stage=None),
                    Image("iboot_d.bin", stage=None),
                    Image("irfs.bin", stage=None),
                    Image("mcore_b.elf", stage=None),
                    Image("mcore_d.elf", stage=None),
                    Image("hostifc.txt", stage=None),
                )),
                Image("logelfs.zip", stage=None),
                Image("config.zip", stage=None),
                Image("NV.bin", stage=None, split=(
                    Image("TOC.bin", stage=None),
                    Image("PERM.bin", stage=None),
                    Image("CUST.bin", stage=None),
                    Image("SYS.bin", stage=None),
                    Image("IFS.bin", stage=None),
                    Image("AFS.bin", stage=None),
                )),
                Image("DNT-CERT.bin", stage=None),
                Image("tail.bin", stage=None),
            )),
        )
    )
