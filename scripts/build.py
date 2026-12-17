#!/usr/bin/env python3
import argparse
import importlib
from pathlib import Path
import shutil

from sign import Signer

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
    if image.stage is not None:
        signer.sign_file(path, image.stage, update_header=image.update_header,
                         no_crc=image.no_crc, key_type=int(image.ree))
    return path

def main(argv=None):
    parser = argparse.ArgumentParser(description="Rebuild Samsung Exynos images")
    parser.add_argument("soc")
    parser.add_argument("keys_path", type=Path)
    parser.add_argument("work_dir", type=Path)
    parser.add_argument("rb_count", nargs="?", type=int)
    args = parser.parse_args(argv)
    soc = importlib.import_module(args.soc).soc_data()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    signer = Signer(args.keys_path, soc.signing_type, args.rb_count)
    for image in soc.odin:
        build_image(image, args.work_dir, signer)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
