"""Recover lexical XOR masks and trace exact queries to content ordinals."""

import argparse
import json
import mmap
import struct
from collections import Counter, defaultdict
from pathlib import Path

from step09a_inspect_regions import ROOT, U32, WORDS
from step09b_analyse_indexes import CONTENT_SLOT, INDEX_SLOT, read_interval
from step10_extract_lexical_data import LEXICAL_SLOT, read_keys

LEXICAL_FRAME = struct.Struct(">BBIi")
POSTING_SLOT = 0x28
LEMMA_BUCKET = ord("A")
CONTENT_HEADER = struct.Struct(">Ih")


def xor_bytes(first, second):
    return bytes(a ^ b for a, b in zip(first, second))


def decode_unsigned(db, offset, end):
    if offset >= end:
        raise ValueError("Missing posting integer")
    first = db[offset]
    width = 1
    while width <= 5 and first & (0x100 >> width):
        width += 1
    if width > 5 or offset + width > end:
        raise ValueError(f"Invalid posting integer at {offset:#x}")
    payload_bits = 7 * width
    value = int.from_bytes(db[offset:offset + width], "big") & ((1 << payload_bits) - 1)
    return value, offset + width


def read_postings(db, start, end, count, offsets):
    if not 0 < count <= (end - start) // 2:
        raise ValueError(f"Invalid posting count at {start:#x}")
    position = start
    ordinal = 0
    postings = []
    for _ in range(count):
        delta, position = decode_unsigned(db, position, end)
        position_value, position = decode_unsigned(db, position, end)
        ordinal += delta
        if ordinal >= len(offsets):
            raise ValueError(f"Invalid content ordinal {ordinal} at {position:#x}")
        address = offsets[ordinal]
        length, marker = CONTENT_HEADER.unpack_from(db, address)
        if length < CONTENT_HEADER.size or (marker < 0 and length < 10):
            raise ValueError(f"Posting points to an invalid content frame at {address:#x}")
        posting = {
            "content_ordinal": ordinal,
            "content_offset": address,
            "position_value": position_value,
            "content_marker": marker,
        }
        if marker < 0:
            posting["referenced_ordinal"] = U32.unpack_from(db, address + 6)[0]
        postings.append(posting)
    return position, postings


def load_buckets(db):
    base, end = read_interval(db, LEXICAL_SLOT)
    return {
        index: (base + reference, read_keys(db, base, end, reference))
        for index, (reference,) in enumerate(struct.iter_unpack(">I", db[base + 12:base + 1036]))
        if reference
    }


def learn_masks(db, buckets):
    masks = {}
    for _, keys in buckets.values():
        for key in keys:
            anchor = key["referenced_offset"]
            raw_key = bytes.fromhex(key["key_hex"])
            length = db[anchor]
            token = db[anchor + LEXICAL_FRAME.size:anchor + length]
            if len(token) != len(raw_key):
                raise ValueError(f"Sparse key length disagrees with frame at {anchor:#x}")
            mask = xor_bytes(token, raw_key)
            previous = masks.get(mask[0], b"")
            if not (previous.startswith(mask) or mask.startswith(previous)):
                raise ValueError(f"Inconsistent XOR mask at {anchor:#x}")
            masks[mask[0]] = max(previous, mask, key=len)
    return masks


def trace(db, queries, lemma_anchors=None):
    buckets = load_buckets(db)
    masks = learn_masks(db, buckets)
    encrypted = defaultdict(set)
    for query in queries:
        raw = query.encode("cp1252")
        for mask in masks.values():
            if len(mask) >= len(raw):
                encrypted[xor_bytes(raw, mask)].add(query)
    if any(not any(query in matches for matches in encrypted.values()) for query in queries):
        raise ValueError("At least one query exceeds the observed mask lengths")
    query_lengths = {len(token) for token in encrypted}

    post_base, post_end = read_interval(db, POSTING_SLOT)
    content_base, _ = read_interval(db, CONTENT_SLOT)
    index_base, index_end = read_interval(db, INDEX_SLOT)
    offsets = [content_base + value for (value,) in struct.iter_unpack(">I", db[index_base:index_end])]
    results = []
    total = 0
    checked_anchors = 0
    opaque_anchors = 0
    lemma_targets = Counter()
    lemma_markers = Counter()
    lemma_positions = Counter()
    lemma_opaque = 0
    for bucket, (directory, keys) in buckets.items():
        anchors = {key["referenced_offset"]: key for key in keys}
        cursor = min(anchors)
        previous = db[cursor + 1]
        size = 0
        while cursor < directory - 1:
            length, previous_size, relative, count = LEXICAL_FRAME.unpack_from(db, cursor)
            following = cursor + length
            start = post_base + relative
            if previous_size != previous or length <= LEXICAL_FRAME.size or following >= directory:
                raise ValueError(f"Invalid lexical frame at {cursor:#x}")
            if count == 0 or start >= post_end:
                raise ValueError(f"Invalid lexical posting header at {cursor:#x}")
            if bucket == LEMMA_BUCKET or cursor in anchors or length - LEXICAL_FRAME.size in query_lengths:
                token = db[cursor + LEXICAL_FRAME.size:following]
                if bucket == LEMMA_BUCKET or cursor in anchors or token in encrypted:
                    if following < directory - 1:
                        limit = post_base + U32.unpack_from(db, following + 2)[0]
                        if not start < limit <= post_end:
                            raise ValueError(f"Invalid posting boundary at {cursor:#x}")
                    else:
                        limit = post_end
                    postings = None
                    if count > 0:
                        consumed, postings = read_postings(db, start, limit, count, offsets)
                        if following < directory - 1 and consumed != limit:
                            raise ValueError(f"Posting data length disagrees at {cursor:#x}")
                    if cursor in anchors:
                        checked_anchors += count > 0
                        opaque_anchors += count < 0
                    if bucket == LEMMA_BUCKET:
                        if lemma_anchors is not None and cursor in anchors and postings is not None:
                            anchor = anchors[cursor]
                            lemma_anchors.append({
                                "lemma_key": anchor["key"],
                                "lemma_key_hex": anchor["key_hex"],
                                "sparse_text_offset": anchor["text_offset"],
                                "lexical_offset": cursor,
                                "posting_offset": start,
                                "postings": postings,
                            })
                        if postings is None:
                            lemma_opaque += 1
                        else:
                            for posting in postings:
                                lemma_targets[posting["content_ordinal"]] += 1
                                lemma_markers[posting["content_marker"] < 0] += 1
                                lemma_positions[posting["position_value"]] += 1
                    for query in sorted(encrypted.get(token, ())):
                        if cursor not in anchors or bytes.fromhex(anchors[cursor]["key_hex"]) == query.encode("cp1252"):
                            results.append({
                                "query": query,
                                "bucket": bucket,
                                "lexical_offset": cursor,
                                "posting_offset": start,
                                "posting_count_field": count,
                                "postings": postings,
                            })
            size += 1
            previous = length
            cursor = following
        if cursor != directory - 1 or db[cursor] != 0:
            raise ValueError(f"Missing lexical terminator in bucket {bucket}")
        print("bucket", bucket, "frames", size)
        total += size
    print("Total traversed lexical records:", total)
    print("Sparse anchors with decoded and opaque posting lists:", checked_anchors, opaque_anchors)
    print("XOR mask lengths:", sorted(map(len, masks.values())))
    print("Bucket A distinct target ordinals, first, last:",
          len(lemma_targets), min(lemma_targets), max(lemma_targets))
    print("Bucket A postings split by negative content marker:", lemma_markers)
    print("Bucket A most common position values:", lemma_positions.most_common(12))
    print("Bucket A opaque posting lists:", lemma_opaque)
    for row in results:
        preview = ([(item["content_ordinal"], item["position_value"]) for item in row["postings"][:12]]
                   if row["postings"] is not None else "opaque posting list")
        print(row["query"], row["bucket"], row["lexical_offset"], row["posting_count_field"], preview)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=ROOT.parent / "ZING2008.DAT")
    parser.add_argument("--query", action="append")
    parser.add_argument("--output", type=Path, default=ROOT / "exports" / "lexical_posting_samples.json")
    parser.add_argument("--lemma-anchors", type=Path)
    args = parser.parse_args()
    anchors = [] if args.lemma_anchors else None
    with args.source.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as db:
        rows = trace(db, args.query or WORDS, anchors)
    args.output.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if anchors is not None:
        args.lemma_anchors.write_text(json.dumps(anchors, indent=2, ensure_ascii=False) + "\n",
                                     encoding="utf-8")
        print("Exported lemma-field sparse anchors:", len(anchors))


if __name__ == "__main__":
    main()
