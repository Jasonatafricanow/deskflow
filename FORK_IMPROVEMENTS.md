# Fork Improvements (`Jasonatafricanow/deskflow` — `perf/png-clipboard-opt`)

> AI / LLM fork-diff reading guide: [`llms.txt`](llms.txt)

This branch extends upstream [`deskflow/deskflow`](https://github.com/deskflow/deskflow) (`v1.27.0` base, tagged `v1.27.0-opt2` → `v1.27.0-opt4`) with two Windows-focused performance and reliability upgrades for multi-machine LAN workflows (~3,200+ LOC C++ + unit tests):

## 1. Fast Win32 PNG Clipboard Passthrough & 64 KB TLS Writes
Commits: `d0f350d`, `3394ecd`
- **Native PNG passthrough (`MSWindowsClipboardPNGConverter.cpp/.h`)**: Preserves native Windows `"PNG"` clipboard payloads instead of forcing full uncompressed BMP/DIB re-encoding across the wire, trimming trailing padding cleanly (`trimPngLength`).
- **Zlib level-1 PNG compression & direct `BI_BITFIELDS` read**: Encodes DIB-only screenshots to PNG with fast zlib level-1 compression and direct `BI_BITFIELDS` pixel parsing to cut capture/transfer latency.
- **Delayed DIB rendering & sequence-number cache (`MSWindowsClipboard.cpp`, `MSWindowsComputer.cpp`)**: Avoids redundant conversions when clipboard sequence numbers have not changed and defers heavy DIB materialization until requested.
- **64 KB TLS socket writes (`SecureSocket.cpp`)**: Reduces write-call overhead for large clipboard chunks over TLS.

## 2. Hybrid Win32 File Transfer (`<= 50 MiB` Inline / `> 50 MiB` Ephemeral TLS 1.3 LAN Server)
Commits: `8b8cb64`, `ad63b59`
- **Dual-path transfer (`MSWindowsFileTransferManager.cpp/.h`, ~2,390 LOC)**:
  - **Small files/folders (`<= 50 MiB`, up to 10,000 entries)**: Packed inline inside `IClipboard::Format::FileList` and sent over Deskflow's existing TLS control channel.
  - **Large files/folders (`> 50 MiB`)**: Registered on an **ephemeral local TLS 1.3 LAN server** secured with an in-memory **P-256 ECDSA certificate** (pinned by SHA-256) and a **256-bit random token**, advertising only a ~300-byte LAN offer over Deskflow's encrypted control channel.
- **Zero-blocking Windows delayed rendering**: The receiver registers `CF_HDROP = nullptr` on a dedicated background clipboard-owner window thread so mouse/keyboard hooks never stall and **zero bytes move over the LAN until the user presses `Ctrl+V`**, streaming in 256 KB chunks on demand.
- **Tests & build (`ClipboardTests.cpp`, `MSWindowsClipboardTests.cpp`, `CMakeLists.txt`)**: Added unit tests for PNG conversion, hybrid file-transfer envelopes/limits, and OpenSSL test target linking on Win32.
