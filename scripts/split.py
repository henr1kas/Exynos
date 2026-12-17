#!/usr/bin/env python3
import argparse
from binascii import crc32
import ctypes
import mmap
from pathlib import Path
import re
import shutil
import struct

from cryptography.exceptions import InvalidSignature

from helpers import ST2ECDSA, ST2RSA, get_target_boundary, load_sbl1_footer
from keystorage import load as load_keystorage
from soc import SOC_NAMES, load_soc

def image_data(path):
    with path.open("rb") as file:
        return memoryview(mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ))

class Splitter:
    def __init__(self, indir):
        fld = indir / "fld.bin"
        bl1 = load_sbl1_footer(image_data(fld if fld.exists() else indir / "sboot.bin"))
        self.bl1_size = ctypes.sizeof(bl1)
        self.legacy = bl1.codesigner_version == 3
        ecdsa = bl1.codesigner_version == 5
        self.footer = ST2ECDSA if ecdsa else ST2RSA
        self.size = ctypes.sizeof(self.footer)
        blobs = (bl1.st2_key_tee, bl1.st2_key_ree) if ecdsa else (bl1.st2_publickey,)
        self.keys = {i: self.footer.public_key(blob) for i, blob in enumerate(blobs)}
        self.indices = [crc32(blob) for blob in blobs]
        self.modem_keys = {}
        path = indir / "keystorage.bin"
        if path.is_file():
            store = load_keystorage(path)
            for meta, slot in zip(store.header.key_meta[:store.header.key_count], store.pubkey):
                if meta.sign_type == bl1.signing_type and meta.key_name == "cp_key":
                    self.modem_keys[meta.key_index] = self.footer.public_key(slot.pubkey)

    def valid(self, data, clear_checksum=False):
        if len(data) < self.size:
            return False
        footer = self.footer.from_buffer_copy(data, len(data) - self.size)
        key = (self.modem_keys.get(footer.key_index) if footer.key_type == 2
               else self.keys.get(footer.key_type))
        if key is None:
            return False
        body = data[:self.footer.signature.offset - self.size]
        if clear_checksum:
            body = bytes(body[:4]) + bytes(4) + body[8:]
        try:
            footer.verify(key, body)
        except InvalidSignature:
            return False
        return True

    def boot_ranges(self, data, parts, boundary):
        limit = boundary - self.size
        prefix = bytes(data[limit:limit + 8])
        last = 0
        for i, part in enumerate(parts):
            if part.unsigned:
                continue
            if part.is_stage1:
                start, end = 0, self.bl1_size
            else:
                index = 0 if part.no_crc else self.indices[part.ree]
                marker = re.compile(re.escape(prefix + struct.pack("<II", part.ree, index)))
                ends = [m.start() + self.size for m in marker.finditer(data, last, limit)
                        if m.start() + self.size <= limit]
                if part.split:
                    ends.reverse()
                gap = i and parts[i - 1].unsigned
                starts = gap_starts(data, last, ends) if gap else (last,)
                for start, end in ((s, e) for s in starts for e in ends if s + self.size <= e):
                    if self.valid(data[start:end], part.update_header):
                        break
                else:
                    raise ValueError(f"No valid signature for {part.name} after {last:#x}")
            yield i, start, end
            last = end

    def modem_ranges(self, data, parts):
        if len(data) < 0x200:
            raise ValueError("Truncated modem TOC")
        if not self.legacy and data[:4] != b"TOC\0":
            raise ValueError("Missing modem TOC")
        entries = {"TOC": (0, 0x200)} if self.legacy else {}
        for offset in range(0, 0x200, 32):
            if self.legacy:
                start, size, name = struct.unpack_from("<II12x12s", data, offset)
            else:
                name, start, size = struct.unpack_from("<12sI4xI", data, offset)
            if start == 0xffffffff or not name[0]:
                break
            entries[name.rstrip(b"\0").decode()] = (start, start + size)
        for i, part in enumerate(parts):
            if part.name.startswith("pad") or part.name.endswith("tail.bin"):
                continue
            name = part.name if part.name in entries else part.name.removesuffix(".bin")
            if name not in entries:
                raise ValueError(f"Missing modem TOC entry: {name}")
            start, end = entries[name]
            if not part.unsigned and not self.valid(data[start:end]):
                raise ValueError(f"Invalid modem signature for {name}")
            yield i, start, end

    def split(self, image, data, directory, modem=False):
        boundary = get_target_boundary(data)
        if not image.unsigned and not self.valid(data[:boundary]):
            raise ValueError(f"Invalid signature for {image.name}")
        ranges = (self.modem_ranges(data, image.split) if modem
                  else self.boot_ranges(data, image.split, boundary))
        chunks = []
        last = 0
        for i, start, end in ranges:
            if i == len(chunks) + 1 and start >= last:
                chunks.append(data[last:start])
                last = start
            if i != len(chunks) or start != last or not start < end <= len(data):
                raise ValueError(f"{image.split[i].name}: invalid range [{start:#x}, {end:#x})")
            chunks.append(data[start:end])
            last = end
        if last < len(data):
            chunks.append(data[last:])
        if len(chunks) != len(image.split):
            raise ValueError(f"{image.name}: expected {len(image.split)} parts, found {len(chunks)}")
        directory.mkdir(parents=True, exist_ok=True)
        for part, chunk in zip(image.split, chunks):
            path = directory / part.name
            path.write_bytes(chunk)
            print(f"{path}: {len(chunk):#x} bytes")
            if part.split:
                self.split(part, chunk, path.with_suffix(""), modem)
            elif part.crypt:
                part.crypt(path, True)

def gap_starts(data, last, ends):
    if not ends:
        return
    for m in re.compile(b"SPKG").finditer(data, last, ends[0] - 12):
        size, trailer = struct.unpack_from("<I4xI", data, m.start() + 4)
        if m.start() + 16 + size + trailer == ends[0]:
            yield m.start()
    pages = range((last // 0x800 + 1) * 0x800, max(ends), 0x800)
    for p in pages:
        if data[p-16:p] == bytes(16) and data[p:p+16] != bytes(16):
            yield p
    yield from pages

def main():
    parser = argparse.ArgumentParser(description="Samsung Exynos bootloader splitter")
    parser.add_argument("soc", choices=SOC_NAMES)
    parser.add_argument("indir", type=Path)
    parser.add_argument("outdir", type=Path)
    args = parser.parse_args()
    soc = load_soc(args.soc)
    splitter = Splitter(args.indir)
    args.outdir.mkdir(parents=True, exist_ok=True)
    for image in soc.odin:
        src, dst = args.indir / image.name, args.outdir / image.name
        if image.split:
            splitter.split(image, image_data(src), dst.with_suffix(""), image.name == "modem.bin")
        else:
            shutil.copy(src, dst)
            if image.crypt:
                image.crypt(dst, True)

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"split: {error}")
