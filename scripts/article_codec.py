"""Decode ZING2008.DAT content records. Only Python's standard library is needed."""
from functools import lru_cache
import hashlib
import struct
import zlib

DAT_SHA256 = "d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962"
PRESET_SHA256 = "7f3b7f58722b305a8f4a86372eea5087fab9540191a3f87a49892b7974520a25"
CONTENT = (425089977, 624977402)
INDEX = (298749824, 304434784)
PRESET = (0x11CE1276, 0x11CE8F76)
COUNT = (INDEX[1] - INDEX[0]) // 4
ARTICLE_BLOCK = 1789
PRESET_BLOCK = 1023
MAX_FRAME = 1 << 20
MAX_OUTPUT = 16 << 20

# Each nibble is a block number, not a byte offset. Both content readers
# contained the same 256 little-endian DWORD offsets, each divisible by 1789.
ARTICLE_SLOTS = bytes.fromhex(
    "0b339f8621a8dd7d4f7365545fb64801362e434748bacd9ac57be56938cf5d4c"
    "922bc56dbdfb97f50328233be9a80d7408d2fd1e1c6bbdef4963b2a324abfb6d"
    "57618501a96d62908eae75fae6041e1fc125aa87617582c00b691c1e41ae91d9"
    "3c9c21c07b72ca4cc17045f9eda5f20fd99788453c30a2e874736fae80eb0e3f"
)
# Only these 32 selections are needed for this edition's 32,000-byte preset.
PRESET_SLOTS = tuple(int(c, 16) for c in "2ce24b8a1bcff58a11c1936be3f82ea4")


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def read_at(source, offset, size):
    if offset < 0 or not 0 <= size <= MAX_FRAME:
        raise ValueError("Invalid read bounds")
    source.seek(offset)
    data = source.read(size)
    if len(data) != size:
        raise ValueError("Truncated file at byte %d" % offset)
    return data


@lru_cache(maxsize=2)
def pad_blocks(seed, size):
    """Low byte of each output of 0044e4e0, in sixteen consecutive blocks."""
    state = seed or 0x4c5
    data = bytearray()
    for _ in range(size * 16):
        state = (state * 1221) & 0x7fffffff
        data.append((state >> 16) & 255)
    return tuple(bytes(data[i:i + size]) for i in range(0, len(data), size))


def selector(position, size):
    """0044d360 uses the pre-read logical position and actual bytes returned."""
    return (position + (position >> 8) + (position >> 16) + size) & 255


def article_slot(index):
    return (ARTICLE_SLOTS[index >> 1] >> (0 if index & 1 else 4)) & 15


def xor_block(block, pad):
    if len(block) > len(pad):
        raise ValueError("Short pad")
    # The integer representation makes this bytewise XOR fast on large records.
    return (int.from_bytes(block, "little") ^
            int.from_bytes(pad[:len(block)], "little")).to_bytes(len(block), "little")


def unmask(payload, position):
    pads = pad_blocks(10228, ARTICLE_BLOCK)
    output = bytearray()
    for i in range(0, len(payload), ARTICLE_BLOCK):
        part = payload[i:i + ARTICLE_BLOCK]
        slot = article_slot(selector(position + i, len(part)))
        output.extend(xor_block(part, pads[slot]))
    return bytes(output)


def read_preset(source):
    data = read_at(source, PRESET[0], PRESET[1] - PRESET[0])
    pads = pad_blocks(0, PRESET_BLOCK)
    preset = b"".join(xor_block(data[i:i + PRESET_BLOCK], pads[slot])
                      for i, slot in zip(range(0, len(data), PRESET_BLOCK), PRESET_SLOTS))
    if hashlib.sha256(preset).hexdigest() != PRESET_SHA256:
        raise ValueError("Unexpected preset dictionary")
    return preset


def expand(payload, position, preset):
    stream = unmask(payload, position)
    if stream[:6] != b"\x78\xf9\x35\x35\xf9\x43":
        raise ValueError("Unexpected zlib header or dictionary ID")
    inflater = zlib.decompressobj(zdict=preset)
    decoded = inflater.decompress(stream, MAX_OUTPUT + 1)
    if len(decoded) > MAX_OUTPUT or not inflater.eof or inflater.unconsumed_tail or inflater.unused_data:
        raise ValueError("Incomplete, oversized or trailing zlib data")
    return decoded


class Articles:
    """Read a bounded portion of the big-endian content boundary table at a time."""

    def __init__(self, source):
        self.source = source
        for slot, expected in ((0, CONTENT), (9, INDEX), (10, PRESET)):
            entry = read_at(source, 20 + slot * 10, 10)
            if struct.unpack(">IIH", entry) != (*expected, 1):
                raise ValueError("Unexpected descriptor %d" % slot)
        self.preset = read_preset(source)

    def intervals(self, first=0, stop=COUNT):
        if not 0 <= first <= stop <= COUNT:
            raise ValueError("Invalid ordinal range")
        for start in range(first, stop, 8192):
            end = min(start + 8192, stop)
            count = min(end + 1, COUNT) - start
            data = read_at(self.source, INDEX[0] + 4 * start, 4 * count)
            offsets = [CONTENT[0] + n for n, in struct.iter_unpack(">I", data)]
            if end == COUNT:
                offsets.append(CONTENT[1])
            for i, (a, b) in enumerate(zip(offsets, offsets[1:])):
                if not CONTENT[0] <= a < b <= CONTENT[1] or not 4 <= b - a <= MAX_FRAME:
                    raise ValueError("Unsafe frame interval at ordinal %d" % (start + i))
                yield start + i, a, b

    def decode(self, ordinal, address, raw):
        if not 0 <= ordinal < COUNT or not CONTENT[0] <= address < address + len(raw) <= CONTENT[1]:
            raise ValueError("Out-of-range frame")
        if len(raw) < 4 or len(raw) > MAX_FRAME:
            raise ValueError("Invalid frame size")
        size = int.from_bytes(raw[:4], "big")
        if size == 0 and len(raw) == 4:
            return None, None, b""
        if size != len(raw) or size < 6:
            raise ValueError("Invalid length word")
        marker = struct.unpack_from(">h", raw, 4)[0]
        header = 6 if marker >= 0 else 10
        if size <= header:
            raise ValueError("Truncated frame")
        parent = int.from_bytes(raw[6:10], "big") if marker < 0 else None
        if parent is not None and parent >= ordinal:
            raise ValueError("Invalid parent")
        decoded = expand(raw[header:], address + header - CONTENT[0], self.preset)
        if abs(marker) > len(decoded):
            raise ValueError("Heading exceeds decoded record")
        return marker, parent, decoded

    def get(self, ordinal):
        _, a, b = next(self.intervals(ordinal, ordinal + 1))
        raw = read_at(self.source, a, b - a)
        return a, raw, self.decode(ordinal, a, raw)
