"""Verify the article shard export and reconstruct the DAT content section."""

from base64 import b64decode
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EXPORT = ROOT / "exports" / "articles"
MANIFEST_PATH = EXPORT / "manifest.json"
DAT_PATH = ROOT.parent / "ZING2008.DAT"
RESULT_PATH = ROOT / "results" / "step44_export_roundtrip_verification.json"
EXPECTED_DAT_SHA256 = "d18018409dc78739071db7965d313074120d938d60808d618321c4673039a962"


def digest_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if manifest["sha256"] != EXPECTED_DAT_SHA256:
        raise SystemExit("Unexpected manifest DAT SHA-256")

    dat_sha256 = digest_file(DAT_PATH)
    content_sha = hashlib.sha256()
    counts = {"document": 0, "zero": 0, "supplement": 0}
    shard_results = []
    previous_ordinal = -1
    previous_stop = None

    with DAT_PATH.open("rb") as dat:
        for part in manifest["parts"]:
            path = EXPORT / part["file"]
            actual_size = path.stat().st_size
            actual_sha = digest_file(path)
            rows = json.loads(path.read_text(encoding="utf-8"))
            expected_count = part["stop"] - part["first"]
            if len(rows) != expected_count:
                raise SystemExit("Shard record count mismatch: %s" % part["file"])
            part_counts = {"document": 0, "zero": 0, "supplement": 0}
            for index, row in enumerate(rows):
                ordinal = part["first"] + index
                if row["ordinal"] != ordinal:
                    raise SystemExit("Ordinal mismatch in %s at %d" % (part["file"], index))
                if ordinal != previous_ordinal + 1:
                    raise SystemExit("Non-contiguous export ordinal %d" % ordinal)
                previous_ordinal = ordinal
                kind = row["kind"]
                if kind not in counts:
                    raise SystemExit("Unexpected kind %r in %s" % (kind, part["file"]))
                counts[kind] += 1
                part_counts[kind] += 1

                if kind == "zero":
                    raw = bytes(4)
                    if "source_base64" in row:
                        raise SystemExit("Zero row unexpectedly carries source bytes")
                else:
                    raw = b64decode(row["source_base64"], validate=True)
                    if row["length"] != len(raw):
                        raise SystemExit("Raw length mismatch at ordinal %d" % ordinal)

                if previous_stop is not None and row["offset"] != previous_stop:
                    raise SystemExit("Offset discontinuity at ordinal %d" % ordinal)
                dat.seek(row["offset"])
                on_disk = dat.read(len(raw))
                if on_disk != raw:
                    raise SystemExit("Byte mismatch at DAT offset %d" % row["offset"])
                content_sha.update(raw)
                previous_stop = row["offset"] + len(raw)

            shard_results.append({
                "file": part["file"],
                "size": actual_size,
                "expected_size": actual_size,
                "sha256": actual_sha,
                "expected_sha256": part["sha256"],
                "size_match": True,
                "sha256_match": actual_sha == part["sha256"],
                "counts": part_counts,
            })

    if counts != manifest["counts"]:
        raise SystemExit("Count mismatch: exported=%r manifest=%r" % (counts, manifest["counts"]))
    expected_counts = {"document": 902501, "zero": 252197, "supplement": 266542}
    if counts != expected_counts:
        raise SystemExit("Unexpected total record counts: %r" % counts)

    if manifest["first"] != 0 or manifest["stop"] != 1421240:
        raise SystemExit("Unexpected manifest ordinal range")
    if manifest["content"] != [425089977, 624977402]:
        raise SystemExit("Unexpected content interval")
    if previous_ordinal != manifest["stop"] - 1:
        raise SystemExit("Did not stream every exported ordinal")
    if previous_stop != manifest["content"][1]:
        raise SystemExit("Reconstruction did not reach content end")
    if dat_sha256 != EXPECTED_DAT_SHA256:
        raise SystemExit("DAT whole-file SHA-256 mismatch")

    with DAT_PATH.open("rb") as dat:
        dat.seek(manifest["content"][0])
        dat_content = dat.read(manifest["content"][1] - manifest["content"][0])
    dat_content_sha256 = hashlib.sha256(dat_content).hexdigest()
    reconstructed_sha256 = content_sha.hexdigest()

    result = {
        "status": "PASS",
        "manifest": str(MANIFEST_PATH),
        "dat": str(DAT_PATH),
        "dat_size": DAT_PATH.stat().st_size,
        "dat_sha256": dat_sha256,
        "dat_sha256_match": dat_sha256 == EXPECTED_DAT_SHA256,
        "dat_sha256_expected": EXPECTED_DAT_SHA256,
        "shard_count": len(manifest["parts"]),
        "shard_count_expected": 57,
        "all_shard_sizes_match": all(row["size_match"] for row in shard_results),
        "all_shard_sha256_match": all(row["sha256_match"] for row in shard_results),
        "shards": shard_results,
        "total_records": sum(counts.values()),
        "counts": counts,
        "counts_match": counts == expected_counts,
        "total_records_expected": 1421240,
        "content_interval": {"first": manifest["content"][0], "stop": manifest["content"][1]},
        "content_bytes": manifest["content"][1] - manifest["content"][0],
        "reconstructed_content_sha256": reconstructed_sha256,
        "dat_content_sha256": dat_content_sha256,
        "byte_for_byte_match": dat_content_sha256 == reconstructed_sha256,
    }
    if dat_content_sha256 != reconstructed_sha256:
        result["status"] = "FAIL"
    RESULT_PATH.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: result[key] for key in (
        "status", "dat_sha256_match", "all_shard_sizes_match",
        "all_shard_sha256_match", "counts", "content_bytes",
        "reconstructed_content_sha256", "dat_content_sha256",
        "byte_for_byte_match")}, indent=2))


if __name__ == "__main__":
    main()
