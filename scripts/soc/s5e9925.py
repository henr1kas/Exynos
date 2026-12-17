from helpers import Image, SoC

def soc_data():
    return SoC(
        signing_type=4,
        odin=(
            Image("fld.bin", ree=True, split=(
                Image("stsocbl1.bin", is_stage1=True),
                Image("dbgc.bin"),
                Image("hostbl1.bin"),
                Image("tail.bin", unsigned=True), #32tag+signerv3+avb
            )),
            Image("harx.bin", ree=True, split=(
                Image("harx.bin", ree=True),
                Image("tail.bin", unsigned=True), # signerv3+avb
            )),
            Image("keystorage.bin", ree=True, split=(
                Image("keystorage.bin"),
                Image("tail.bin", unsigned=True), # signerv3+avb
            )),
            Image("ldfw.img", ree=True, split=(
                Image("ldfw.bin"),
                Image("tail.bin", unsigned=True), # signerv3+avb
            )),
            Image("modem.bin", ree=True, split=(
                Image("TOC.bin"),
                Image("pad.bin", unsigned=True),
                Image("BOOT.bin"),
                Image("pad2.bin", unsigned=True),
                Image("MAIN.bin"),
                Image("pad3.bin", unsigned=True),
                Image("VSS.bin"),
                Image("pad4.bin", unsigned=True),
                Image("INFO.bin"),
                Image("tail.bin", unsigned=True),
            )),
            Image("sboot.bin", ree=True, split=(
                Image("epbl.bin", update_header=True),
                Image("bl2.bin", ree=True),
                Image("pad.bin", unsigned=True),
                Image("dpm.img"),
                Image("pad2.bin", unsigned=True),
                Image("bootload.bin", ree=True),
                Image("el3_mon.bin"),
                Image("smap_and_tail.bin", unsigned=True),#smap+32tag+signerv3+avb
            )),
            Image("ssp.img", unsigned=True), #idk
            Image("tzar.img", ree=True),
            Image("tzsw.img", ree=True, split=(
                Image("tzsw.bin"),
                Image("tail.bin", unsigned=True), # signerv3+avb
            )),
            Image("uh.bin", ree=True),
            Image("up_param.bin", unsigned=True),
            Image("B0S_EUR_OPENX.pit", ree=True),
        )
    )
