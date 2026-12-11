"""Inspect the NRV2E-packed executable without launching it.

NRV2E stream semantics reference: UCL's n2e_d.c, by Markus F. X. J. Oberhumer.
https://github.com/korczis/ucl/blob/master/src/n2e_d.c
"""

import re
import struct
import zlib
from pathlib import Path

from step09a_inspect_regions import ROOT


def unpack_nrv2e(data, expected_size):
    position = remaining = bits = 0
    previous_distance = 1
    output = bytearray()

    def bit():
        nonlocal position, remaining, bits
        if remaining == 0:
            bits = struct.unpack_from("<I", data, position)[0]
            position += 4
            remaining = 32
        remaining -= 1
        return (bits >> remaining) & 1

    while len(output) <= expected_size:
        while bit():
            if len(output) == expected_size:
                raise ValueError("UPX output exceeds declared length")
            output.append(data[position])
            position += 1
        code = 1
        while True:
            code = code * 2 + bit()
            if code > 0x1000002:
                raise ValueError("UPX distance code is too large")
            if bit():
                break
            code = (code - 1) * 2 + bit()
        if code == 2:
            distance = previous_distance
            short_length = bit()
        else:
            code = (code - 3) * 256 + data[position]
            position += 1
            if code == 0xFFFFFFFF:
                if len(output) != expected_size or position != len(data):
                    raise ValueError("UPX size does not match header")
                return output
            distance = previous_distance = (code >> 1) + 1
            short_length = not code & 1
        if short_length:
            length = 2 + bit()
        elif bit():
            length = 4 + bit()
        else:
            length = 1
            while True:
                length = length * 2 + bit()
                if length > expected_size:
                    raise ValueError("UPX match length is too large")
                if bit():
                    break
            length += 4
        length += distance > 0x500
        if distance > len(output) or len(output) + length > expected_size:
            raise ValueError("Invalid UPX copy")
        if length <= distance:
            start = len(output) - distance
            output.extend(output[start:start + length])
        else:
            for _ in range(length):
                output.append(output[-distance])
    raise ValueError("UPX end marker was not found")


def main():
    data = (ROOT.parent / "zan.exe").read_bytes()
    header = 992
    if data[header:header + 7] != b"UPX!\x0d\x09\x08":
        raise ValueError("Unexpected UPX header")
    checksum, packed_checksum, size, packed_size = struct.unpack_from("<IIII", data, header + 8)
    packed = data[header + 32:header + 32 + packed_size]
    if zlib.adler32(packed) != packed_checksum:
        raise ValueError("UPX packed checksum mismatch")
    image = unpack_nrv2e(packed, size)
    if zlib.adler32(image) != checksum:
        raise ValueError("UPX unpacked checksum mismatch")
    print("Unpacked bytes:", len(image), "verified Adler-32:", hex(checksum))
    pattern = rb"[ -~]{5,}"
    keywords = rb"(?i)huffman|inflate|zlib|lzss|uncompress|zing2008|readfile|dictionary|decode|decrypt"
    for match in re.finditer(pattern, image):
        if re.search(keywords, match[0]):
            print(hex(match.start()), repr(match[0][:180]))
    for value in (1234567890, 123456789, 987654321):
        pattern = re.escape(struct.pack("<I", value))
        print(f"Little-endian constant {value}:", [hex(m.start()) for m in re.finditer(pattern, image)])


if __name__ == "__main__":
    main()
