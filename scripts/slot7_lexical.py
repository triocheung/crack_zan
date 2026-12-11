"""Lossless annotation of independently supported Slot 7 supplemental bytes."""

import struct

from step09b_analyse_indexes import read_interval
from step20_second_index import frame_metadata, records


def xor_bytes(first, second):
    return bytes(a ^ b for a, b in zip(first, second))


def annotate_body(body, mask, supplemental):
    prefix = body[:3] if len(body) >= 3 else b""
    if not supplemental or not prefix or prefix not in mask:
        return {"prefix_hex": prefix.hex() or None, "decoded_text": None,
                "decoded_prefix_hex": "", "unknown_bytes_hex": body.hex(),
                "byte_round_trip": None}
    payload = body[3:]
    pad = mask[prefix]
    known = xor_bytes(payload, pad)
    unknown = payload[len(known):]
    text = None
    if known and not unknown:
        try:
            decoded = known.decode("cp1252")
        except UnicodeDecodeError:
            decoded = ""
        if decoded and decoded.isprintable():
            text = decoded
    return {"prefix_hex": prefix.hex(), "decoded_text": text,
            "decoded_prefix_hex": known.hex(), "unknown_bytes_hex": unknown.hex(),
            "byte_round_trip": prefix + xor_bytes(known, pad) + unknown == body}


def primary_prefix_map(masks):
    """Map toggled second-byte primary prefixes to existing supplemental mask families."""
    result = {}
    for family in masks:
        primary = bytes((family[0], family[1] ^ 0x08, family[2]))
        if primary in result:
            raise ValueError("Duplicate primary family prefix")
        result[primary] = family
    return result


def annotate_primary_body(body, masks):
    prefix = body[:3] if len(body) >= 3 else b""
    family = primary_prefix_map(masks).get(prefix)
    if family is None:
        return {"prefix_hex": prefix.hex() or None, "family_prefix": None,
                "decoded_text": None, "decoded_prefix_hex": "",
                "unknown_bytes_hex": body.hex(), "byte_round_trip": None}
    payload = body[3:]
    pad = masks[family]
    known_length = min(len(payload), len(pad))
    known = xor_bytes(payload[:known_length], pad[:known_length])
    unknown = payload[known_length:]
    text = None
    if known and not unknown:
        try:
            candidate = known.decode("cp1252")
        except UnicodeDecodeError:
            candidate = ""
        if candidate and candidate.isprintable():
            text = candidate
    return {"prefix_hex": prefix.hex(), "family_prefix": family.hex(),
            "decoded_text": text, "decoded_prefix_hex": known.hex(),
            "unknown_bytes_hex": unknown.hex(),
            "byte_round_trip": prefix + xor_bytes(known, pad[:known_length]) + unknown == body}


def frame(db, offsets, ordinal):
    address = offsets[ordinal]
    size, marker = struct.unpack_from(">Ih", db, address)
    if size < (10 if marker < 0 else 6) or address + size > len(db):
        raise ValueError(f"Invalid frame at ordinal {ordinal}")
    return {"ordinal": ordinal, "offset": address, "end_exclusive": address + size,
            "size": size, "marker_i16be": marker}


def raw_row(ordinal, offset, body, pad, target):
    return {"record_ordinal": ordinal, "source_offset": offset,
            "end_exclusive": offset + 6 + len(body) + len(pad),
            "body_length": len(body), "body_hex": body.hex(), "pad_hex": pad.hex(),
            "trailer_u32be": target}


def lexical_rows(db, masks, first, count):
    start, stop = read_interval(db, 0x50)
    offsets, classes = frame_metadata(db)
    for ordinal, offset, body, pad, target in records(db, start, stop):
        if ordinal == first + count:
            break
        if ordinal < first:
            continue
        supplemental = classes[target] == 2
        row = raw_row(ordinal, offset, body, pad, target)
        row.update(annotate_body(body, masks, supplemental))
        row["content_frame"] = frame(db, offsets, target)
        if supplemental:
            parent = struct.unpack_from(">I", db, offsets[target] + 6)[0]
            row["primary_frame"] = frame(db, offsets, parent)
        yield row


def primary_lexical_rows(db, masks, first, count):
    start, stop = read_interval(db, 0x50)
    offsets, classes = frame_metadata(db)
    for ordinal, offset, body, pad, target in records(db, start, stop):
        if ordinal == first + count:
            break
        if ordinal < first:
            continue
        row = raw_row(ordinal, offset, body, pad, target)
        row.update(annotate_primary_body(body, masks))
        row["primary_frame"] = frame(db, offsets, target)
        row["content_frame_class"] = "primary lexical record"
        yield row
