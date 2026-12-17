#!/usr/bin/env python3
import argparse
from pathlib import Path

from patch import SOC_NAMES, load_patcher

def main(argv=None):
    parser = argparse.ArgumentParser(description="Patch split Samsung Exynos bootloader images")
    parser.add_argument("soc", choices=SOC_NAMES)
    parser.add_argument("keys_path", type=Path)
    parser.add_argument("work_dir", type=Path)
    args = parser.parse_args(argv)
    load_patcher(args.soc).run(args.keys_path, args.work_dir)
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        raise SystemExit(f"patch: {error}")
