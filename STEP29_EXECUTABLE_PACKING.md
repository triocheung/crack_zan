# Step 29 — Executable packing

A bounded read of the original executable found ASCII 2.03 at decimal offset 987, a zero byte, then UPX! at 992. This suggests UPX 2.03 and corroborates the saved UPX0/UPX1 section evidence. The cdBook release version describes the application. Neither version string verifies the compressor or payload integrity. No evidence from these fields identifies SecuROM or resolves whether separate licensing mechanisms exist.

Official UPX 5.3.1 for Win64 recognized win32/pe and reported 62,394,368 bytes compressed to 5,324,288 (8.53%). The integrity test returned [OK]. Version, list and test commands all exited 0. The release ZIP matched its published SHA-256. Both original hashes matched after testing. All five regressions passed during Step 29.

The outer layer is compatible with standard UPX. Neither diagnostic indicated corruption or an unsupported modification. They test executable compression only. Separate licensing or SecuROM remains undetermined, and the article representation remains unknown.

For Step 30, a static Ghidra comparison on a separately authorized analysis copy is technically feasible. Check whether ordinary decompression on the copy succeeds and whether its section mapping and function boundaries explain the saved read frames. Stop if additional protection intervenes. No decompressed copy was created in Step 29.

[Complete command transcripts, exit codes and digests](results/step29_executable_packing.json) · [Official release](https://github.com/upx/upx/releases/tag/v5.3.1)
