#!/usr/bin/env python3
import argparse
from pathlib import Path
import shutil

from sign import Signer
from soc import SOC_NAMES, load_soc

def build_image(image, directory, signer):
    path = directory / image.name
    if image.split:
        parts_dir = path.with_suffix("")
        parts = [build_image(part, parts_dir, signer) for part in image.split]
        with path.open("wb") as target:
            for part in parts:
                with part.open("rb") as source:
                    shutil.copyfileobj(source, target, 1024 * 1024)
    if image.crypt:
        image.crypt(path, False)
    if not image.unsigned:
        signer.sign_file(path, image.is_stage1, update_header=image.update_header,
                         no_crc=image.no_crc, key_type=int(image.ree), signerver_only=False)
    return path

def main(argv=None):
    parser = argparse.ArgumentParser(description="Rebuild Samsung Exynos images")
    parser.add_argument("soc", choices=SOC_NAMES)
    parser.add_argument("keys_path", type=Path)
    parser.add_argument("work_dir", type=Path)
    parser.add_argument("rb_count", nargs="?", type=int)
    args = parser.parse_args(argv)
    soc = load_soc(args.soc)
    args.work_dir.mkdir(parents=True, exist_ok=True)
    signer = Signer(args.keys_path, soc.signing_type, args.rb_count)
    for image in soc.odin:
        build_image(image, args.work_dir, signer)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
