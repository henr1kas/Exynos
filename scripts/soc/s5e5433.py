from helpers import Image, SoC

def soc_data():
    return SoC(
        signing_type=0,
        odin=(
            Image("sboot.bin", no_crc=True, split=(
                Image("inner.bin", no_crc=True, split=(
                    Image("fwbl1.bin", is_stage1=True),
                    Image("bl31.bin", update_header=True, no_crc=True),
                    Image("bl2.bin", no_crc=True),
                    Image("pad.bin", unsigned=True),
                    Image("u-boot.bin", no_crc=True),
                    Image("ssp.img", no_crc=True),
                    Image("vmm.img", no_crc=True),
                    Image("tail.bin", unsigned=True),
                )),
                Image("pad.bin", unsigned=True),
            )),
            Image("modem.bin", no_crc=True, split=(
                Image("TOC.bin", unsigned=True),
                Image("ISSW.bin", unsigned=True),
                Image("CRKC.bin", unsigned=True),
                Image("X-LOADER.bin", unsigned=True),
                Image("MEM_INIT.bin", unsigned=True),
                Image("PWR_MGT.bin", unsigned=True),
                Image("NORMAL.bin", unsigned=True),
                Image("SUB_IMAGE.bin", unsigned=True, split=(
                    Image("TOC.bin", unsigned=True),
                    Image("boot_a.bin", unsigned=True),
                    Image("boot_b.bin", unsigned=True),
                    Image("boot_d.bin", unsigned=True),
                    Image("iboot_a.bin", unsigned=True),
                    Image("iboot_b.bin", unsigned=True),
                    Image("iboot_d.bin", unsigned=True),
                    Image("irfs.bin", unsigned=True),
                    Image("mcore_b.elf", unsigned=True),
                    Image("mcore_d.elf", unsigned=True),
                    Image("hostifc.txt", unsigned=True),
                )),
                Image("logelfs.zip", unsigned=True),
                Image("config.zip", unsigned=True),
                Image("NV.bin", unsigned=True, split=(
                    Image("TOC.bin", unsigned=True),
                    Image("PERM.bin", unsigned=True),
                    Image("CUST.bin", unsigned=True),
                    Image("SYS.bin", unsigned=True),
                    Image("IFS.bin", unsigned=True),
                    Image("AFS.bin", unsigned=True),
                )),
                Image("DNT-CERT.bin", unsigned=True),
                Image("tail.bin", unsigned=True),
            )),
        )
    )
