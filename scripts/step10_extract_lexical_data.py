"""Export the verified framing of sparse lexical keys, retaining raw bytes."""

import argparse
import json
import mmap
import struct
from collections import Counter
from pathlib import Path

from step09a_inspect_regions import ROOT, U32, WORDS
from step09b_analyse_indexes import read_interval

LEXICAL_SLOT = 0x1E
LEXICAL_HEADER = struct.Struct(">III")


def read_keys(db, start, end, directory_reference):
    address = start + directory_reference
    if not start <= address <= end - 4:
        raise ValueError("Bucket reference is outside lexical section")
    count = U32.unpack_from(db, address)[0]
    cursor = address + 4
    previous = -1
    keys = []
    if count > (end - cursor) // 8:
        raise ValueError(f"Impossible key count at {address:#x}: {count}")
    for _ in range(count):
        if cursor + 6 > end:
            raise ValueError(f"Truncated key header at {cursor:#x}")
        reference = U32.unpack_from(db, cursor)[0]
        length, tag = db[cursor + 4:cursor + 6]
        text_offset = cursor + 6
        limit = text_offset + length
        next_key = limit + length % 2
        if (next_key > end or not length or not previous < reference < directory_reference
                or tag != 0 or (length % 2 and db[limit] != 0)):
            raise ValueError(f"Unexpected key framing at {cursor:#x}")
        raw = db[text_offset:limit]
        keys.append({
            "key": raw.decode("cp1252", errors="replace"),
            "key_hex": raw.hex(),
            "tag": tag,
            "record_offset": cursor,
            "text_offset": text_offset,
            "section_relative_reference": reference,
            "referenced_offset": start + reference,
        })
        previous = reference
        cursor = next_key
    return keys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--output", type=Path, default=ROOT / "exports" / "sparse_lexical_keys.json")
    args = parser.parse_args()
    buckets = []
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        start, end = read_interval(db, LEXICAL_SLOT)
        magic_a, magic_b, slots = LEXICAL_HEADER.unpack_from(db, start)
        if (magic_a, magic_b, slots) != (1234567890, 123456789, 256):
            raise ValueError("Unexpected lexical section header")
        table = start + LEXICAL_HEADER.size
        references = [v for (v,) in struct.iter_unpack(">I", db[table:table + slots * 4])]
        for bucket, reference in enumerate(references):
            if not reference:
                continue
            try:
                keys = read_keys(db, start, end, reference)
            except ValueError as error:
                print(f"bucket {bucket} at {start + reference:#x}: {error}")
                continue
            buckets.append({"bucket": bucket, "source_offset": start + reference, "keys": keys})
            for key in keys:
                if key["key"] in WORDS:
                    print("test word", bucket, key)
        print("nonempty slots:", sum(bool(ref) for ref in references))
        print("parsed slots:", len(buckets), "key counts:", Counter(len(bucket["keys"]) for bucket in buckets))
        print("total keys:", sum(len(bucket["keys"]) for bucket in buckets))
    with args.output.open("w", encoding="utf-8") as out:
        json.dump({"encoding_candidate": "Windows-1252", "buckets": buckets},
                  out, ensure_ascii=False, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
