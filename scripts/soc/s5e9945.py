from helpers import Image, SoC

def soc_data():
    return SoC(
        signing_type=4,
        odin=(
            Image("dtp.bin", ree=True),
            #Image("R12S_EUR_OPENX.pit", ree=True),
            Image("fld.bin", ree=True, split=(
                Image("pspbl1.bin", is_stage1=True),
                Image("dbgc.bin"),
                Image("hostbl1.bin"),
                Image("tail.bin", unsigned=True), #32tag+signerv3
            )),
            Image("harx.bin", ree=True, split=(
                Image("harx.bin", ree=True),
                Image("tail.bin", unsigned=True), # signerv3
            )),
            Image("keystorage.bin", ree=True, split=(
                Image("keystorage.bin"),
                Image("tail.bin", unsigned=True), # signerv3
            )),
            Image("ldfw.img", ree=True, split=(
                Image("ldfw.bin"),
                Image("tail.bin", unsigned=True), # signerv3
            )),
            Image("modem.bin", ree=True, split=(
                Image("TOC.bin"),
                Image("pad.bin", unsigned=True),
                Image("BOOT.bin"),
                Image("pad2.bin", unsigned=True),
                Image("MAIN.bin"),
                Image("pad3.bin", unsigned=True),
                Image("VSS.bin"),
                Image("tail.bin", unsigned=True),
            )),
            Image("sboot.bin", ree=True, split=(
                Image("epbl.bin", update_header=True),
                Image("icm.bin", unsigned=True),
                Image("bl2.bin", ree=True),
                Image("pad.bin", unsigned=True),
                Image("dpm.img"),
                Image("pad2.bin", unsigned=True),
                Image("bootload.bin", ree=True, split=(
                    Image("bootload_part1.bin", unsigned=True),
                    Image("spkg1.bin", ree=True),
                    Image("pad.bin", unsigned=True),
                    Image("spkg2.bin", ree=True),
                    Image("bootload_part2.bin", unsigned=True),
                )),
                Image("el3_mon.bin"),
                Image("smap_and_tail.bin", unsigned=True),#smap+32tag+signerv3
            )),
            Image("ssp.img", unsigned=True), #idk
            Image("svm.bin"),
            Image("tzar.img", ree=True, split=(
                Image("tzar.bin"),
                Image("tail.bin", unsigned=True), # signerv3
            )),
            Image("tzsw.img", ree=True, split=(
                Image("tzsw.bin"),
                Image("tail.bin", unsigned=True), # signerv3
            )),
            Image("uh.bin", ree=True),
            Image("up_param.bin", ree=True)
        )
    )
