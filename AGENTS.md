# Deskflow Fork Agent Rules (`perf/png-clipboard-opt`)

## Fork Scope & Upstream Hygiene
- **SSOT**: `FORK_IMPROVEMENTS.md` documents the `v1.27.0` fork delta (Win32 PNG clipboard + hybrid LAN file transfer).
- **Upstream boundary**: Leave upstream Deskflow files untouched unless strictly required for fork features.
- **Scoped fork units**: `src/lib/platform/MSWindowsFileTransferManager.{h,cpp}`, `MSWindowsClipboardPNGConverter.{h,cpp}`, `MSWindowsClipboard.{h,cpp}`, `MSWindowsComputer.{h,cpp}`, `src/lib/net/SecureSocket.cpp`, `src/unittests/platform/MSWindowsClipboardTests.{h,cpp}`.
- **CI security integrity**: Preserve all workflow `permissions:` blocks, commit-SHA pins, and dependency checksums (hardened in `aea4eb0`).

## Security & Resource Boundaries
- **TLS 1.3 floor**: Enforce `SSL_CTX_set_min_proto_version(..., TLS1_3_VERSION)` on both LAN file-transfer server and client (`1273cd7`, `aea4eb0`).
- **Auth & pinning**: Keep ephemeral in-memory P-256 ECDSA SHA-256 cert pinning and 256-bit random token validation intact.
- **Untrusted protocol boundaries**: Treat peer sockets, DFIL envelopes, relative paths, clipboard bytes, PNG streams, and Win32 DIB headers as untrusted.
- **Boundary validation**: Enforce `sanitizeRelativePath` and hard caps (`kMaxEntryCount`, `kMaxInlinePayloadBytes`, `kMaxLanTransferBytes`, `kMaxImageDimension`, `kMaxDecodedImageBytes`) at entry.
- **Mandatory RAII guards**: Wrap all Win32/OpenSSL handles (`HANDLE`, `HGLOBAL`, `HBITMAP`, `SSL*`, `SSL_CTX*`, `EVP_*`, `X509*`) in RAII owners; forbid manual multi-exit cleanup paths.

## Code Density & Testing Law
- **File size budget**: New or split fork translation units MUST stay `<= 600 LOC`.
- **Legacy unit rule**: Do not grow `MSWindowsFileTransferManager.cpp` further; extract cohesive helpers when modifying it.
- **Net LOC discipline**: Fixes and refactors must be net-negative or explicitly justified by a security/protocol invariant.
- **No warning suppression**: Never disable compiler warnings, CodeQL, SonarCloud, or Valgrind checks.
- **No internal mocks**: Test real wire parsers, path sanitizers, PNG/DIB converters, and TLS 1.3 handshakes in `MSWindowsClipboardTests.cpp` / `ClipboardTests.cpp`.
