import argparse
import struct
from pathlib import Path

U32_MAX = 0xFFFFFFFF

def u32(data, off):
    if off < 0 or off + 4 > len(data):
        raise ValueError(f"out-of-bounds uint32 at 0x{off:x}")
    return struct.unpack_from("<I", data, off)[0]

def validate(path):
    data = Path(path).read_bytes()
    print(f"File size: {len(data)} bytes")

    if len(data) < 16:
        raise ValueError("Bookmark is shorter than its minimum header")

    hdr = u32(data, 12)
    if hdr < 16 or hdr > len(data):
        raise ValueError(f"Invalid header offset: {hdr}")

    print(f"Header offset: 0x{hdr:x}")

    toc_off = u32(data, hdr)
    toc_blocks = []
    entries = []
    seen_tocs = set()

    while toc_off:
        if toc_off in seen_tocs:
            raise ValueError("Cyclic TOC chain")
        seen_tocs.add(toc_off)

        t = hdr + toc_off
        if t + 20 > len(data):
            raise ValueError("TOC header outside bookmark")

        size, magic, tid, next_off, count = struct.unpack_from(
            "<IIIII", data, t
        )

        if count > 256:
            raise ValueError(f"TOC entry count too large: {count}")
        if magic != 0xFFFFFFFE:
            raise ValueError(f"Unexpected TOC magic: 0x{magic:08x}")

        end = t + 20 + count * 12
        if end > len(data):
            raise ValueError("TOC entries extend beyond bookmark")

        toc_blocks.append((tid, count))
        for i in range(count):
            k, off, _ = struct.unpack_from("<III", data, t + 20 + i * 12)
            entries.append((k, off))

        toc_off = next_off

        if len(toc_blocks) > 64:
            raise ValueError("Excessive TOC chain length")

    print(f"TOC blocks: {len(toc_blocks)}")
    print(f"TOC entries: {len(entries)}")

    records = {}
    for key, off in entries:
        if off == U32_MAX:
            raise ValueError(f"Key 0x{key:04x} has invalid record offset")

        base = hdr + off
        length = u32(data, base)
        rtype = u32(data, base + 4)

        if base + 8 + length > len(data):
            raise ValueError(f"Record 0x{key:04x} exceeds bookmark")

        records.setdefault(key, []).append((off, rtype, length))

    print("Record boundaries: valid")

    visiting = set()
    visited = set()
    record_count = 0

    def walk(off, depth=0):
        nonlocal record_count

        if depth > 256:
            raise ValueError("Array nesting exceeds 256 levels")
        if off in visiting:
            raise ValueError(f"Cyclic array reference at offset 0x{off:x}")
        if off in visited:
            return

        base = hdr + off
        length = u32(data, base)
        rtype = u32(data, base + 4)

        if base + 8 + length > len(data):
            raise ValueError(f"Invalid record at offset 0x{off:x}")

        record_count += 1

        if rtype == 0x0601:
            if length % 4:
                raise ValueError(
                    f"Array at 0x{off:x} has non-aligned length {length}"
                )

            visiting.add(off)
            for i in range(0, length, 4):
                child = u32(data, base + 8 + i)
                walk(child, depth + 1)
            visiting.remove(off)

        visited.add(off)

    for key, off in entries:
        walk(off)

    print(f"Reachable records: {record_count}")
    print(f"Unique records: {len(visited)}")

    target = records.get(0x2070, [])
    if target:
        for off, rtype, length in target:
            raw = data[hdr + off + 8:hdr + off + 8 + length]
            print(
                f"Key 0x2070: offset=0x{off:x}, "
                f"type=0x{rtype:04x}, length={length}"
            )
            try:
                print("  UTF-8:", raw.decode("utf-8"))
            except UnicodeDecodeError:
                print("  UTF-8: not a plain UTF-8 record")
    else:
        print("Key 0x2070: absent")

    print("RESULT: structural checks passed")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("bookmark")
    args = parser.parse_args()

    try:
        validate(args.bookmark)
    except Exception as exc:
        print(f"RESULT: VALIDATION FAILED: {exc}")
        raise SystemExit(1)
