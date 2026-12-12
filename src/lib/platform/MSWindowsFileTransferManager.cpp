/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include "platform/MSWindowsFileTransferManager.h"

#include "base/Log.h"
#include "platform/MSWindowsClipboard.h"

#include <QHostAddress>
#include <QNetworkInterface>

#include <shellapi.h>
#include <shlobj.h>

#ifdef X509_NAME
#undef X509_NAME
#endif
#ifdef X509_EXTENSIONS
#undef X509_EXTENSIONS
#endif
#ifdef X509_CERT_PAIR
#undef X509_CERT_PAIR
#endif

#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <cwctype>
#include <memory>
#include <set>
#include <sstream>

namespace {

constexpr char kDfilMagic[4] = {'D', 'F', 'I', 'L'};
constexpr char kDfstMagic[4] = {'D', 'F', 'S', 'T'};
constexpr uint8_t kWireVersion = 1;
constexpr uint8_t kModeInline = 1;
constexpr uint8_t kModeLanRef = 2;

constexpr UINT kMsgStageOffer = WM_APP + 1;
constexpr UINT kMsgQuitWindow = WM_APP + 2;
constexpr wchar_t kClipWindowClassName[] = L"DeskflowDelayedFileClipWindow";

constexpr size_t kMaxOutgoingOffers = 4;
constexpr auto kOfferTtl = std::chrono::minutes(30);
constexpr int kMaxConcurrentWorkers = 4;
constexpr int kConnectTimeoutMs = 2000;
constexpr int kSocketIoTimeoutMs = 15000;
constexpr int kSocketBufferBytes = 1024 * 1024;
constexpr uint32_t kMaxTopLevelItems = 4096;
constexpr uint32_t kMaxHosts = 32;
constexpr uint32_t kMaxPathBytes = 4096;
constexpr size_t kMaxKeepTransferDirs = 2;
constexpr auto kStaleTransferAge = std::chrono::minutes(15);

void appendU8(std::string &buf, uint8_t v)
{
  buf.push_back(static_cast<char>(v));
}

void appendU16(std::string &buf, uint16_t v)
{
  buf.push_back(static_cast<char>((v >> 8) & 0xff));
  buf.push_back(static_cast<char>(v & 0xff));
}

void appendU32(std::string &buf, uint32_t v)
{
  buf.push_back(static_cast<char>((v >> 24) & 0xff));
  buf.push_back(static_cast<char>((v >> 16) & 0xff));
  buf.push_back(static_cast<char>((v >> 8) & 0xff));
  buf.push_back(static_cast<char>(v & 0xff));
}

void appendU64(std::string &buf, uint64_t v)
{
  for (int shift = 56; shift >= 0; shift -= 8) {
    buf.push_back(static_cast<char>((v >> shift) & 0xff));
  }
}

bool readU8(const char *&ptr, const char *end, uint8_t &out)
{
  if (end - ptr < 1) {
    return false;
  }
  out = static_cast<uint8_t>(static_cast<unsigned char>(*ptr));
  ++ptr;
  return true;
}

bool readU16(const char *&ptr, const char *end, uint16_t &out)
{
  if (end - ptr < 2) {
    return false;
  }
  const auto *u = reinterpret_cast<const unsigned char *>(ptr);
  out = static_cast<uint16_t>((static_cast<uint16_t>(u[0]) << 8) | static_cast<uint16_t>(u[1]));
  ptr += 2;
  return true;
}

bool readU32(const char *&ptr, const char *end, uint32_t &out)
{
  if (end - ptr < 4) {
    return false;
  }
  const auto *u = reinterpret_cast<const unsigned char *>(ptr);
  out = (static_cast<uint32_t>(u[0]) << 24) | (static_cast<uint32_t>(u[1]) << 16) | (static_cast<uint32_t>(u[2]) << 8) |
        static_cast<uint32_t>(u[3]);
  ptr += 4;
  return true;
}

bool readU64(const char *&ptr, const char *end, uint64_t &out)
{
  if (end - ptr < 8) {
    return false;
  }
  const auto *u = reinterpret_cast<const unsigned char *>(ptr);
  out = 0;
  for (int i = 0; i < 8; ++i) {
    out = (out << 8) | static_cast<uint64_t>(u[i]);
  }
  ptr += 8;
  return true;
}

bool readBytes(const char *&ptr, const char *end, void *dst, size_t len)
{
  if (static_cast<size_t>(end - ptr) < len) {
    return false;
  }
  if (len > 0) {
    std::memcpy(dst, ptr, len);
    ptr += len;
  }
  return true;
}

bool readStringU32(const char *&ptr, const char *end, std::string &out, uint32_t maxLen)
{
  uint32_t len = 0;
  if (!readU32(ptr, end, len) || len > maxLen || static_cast<size_t>(end - ptr) < len) {
    return false;
  }
  out.assign(ptr, len);
  ptr += len;
  return true;
}

bool readStringU16(const char *&ptr, const char *end, std::string &out, uint16_t maxLen)
{
  uint16_t len = 0;
  if (!readU16(ptr, end, len) || len > maxLen || static_cast<size_t>(end - ptr) < len) {
    return false;
  }
  out.assign(ptr, len);
  ptr += len;
  return true;
}

bool sslWriteAll(SSL *ssl, const void *data, size_t len, const std::function<bool()> &shouldCancel)
{
  const auto *ptr = static_cast<const char *>(data);
  size_t remaining = len;
  while (remaining > 0) {
    if (shouldCancel && shouldCancel()) {
      return false;
    }
    const int toWrite = static_cast<int>(std::min<size_t>(remaining, MSWindowsFileTransferManager::kStreamChunkBytes));
    const int n = SSL_write(ssl, ptr, toWrite);
    if (n <= 0) {
      return false;
    }
    ptr += n;
    remaining -= static_cast<size_t>(n);
  }
  return true;
}

bool sslReadExact(SSL *ssl, void *data, size_t len, const std::function<bool()> &shouldCancel)
{
  auto *ptr = static_cast<char *>(data);
  size_t remaining = len;
  while (remaining > 0) {
    if (shouldCancel && shouldCancel()) {
      return false;
    }
    const int toRead = static_cast<int>(std::min<size_t>(remaining, MSWindowsFileTransferManager::kStreamChunkBytes));
    const int n = SSL_read(ssl, ptr, toRead);
    if (n <= 0) {
      return false;
    }
    ptr += n;
    remaining -= static_cast<size_t>(n);
  }
  return true;
}

bool sslWriteU8(SSL *ssl, uint8_t v, const std::function<bool()> &shouldCancel)
{
  return sslWriteAll(ssl, &v, 1, shouldCancel);
}

bool sslWriteU32(SSL *ssl, uint32_t v, const std::function<bool()> &shouldCancel)
{
  std::string tmp;
  tmp.reserve(4);
  appendU32(tmp, v);
  return sslWriteAll(ssl, tmp.data(), 4, shouldCancel);
}

bool sslWriteU64(SSL *ssl, uint64_t v, const std::function<bool()> &shouldCancel)
{
  std::string tmp;
  tmp.reserve(8);
  appendU64(tmp, v);
  return sslWriteAll(ssl, tmp.data(), 8, shouldCancel);
}

bool sslReadU8(SSL *ssl, uint8_t &out, const std::function<bool()> &shouldCancel)
{
  return sslReadExact(ssl, &out, 1, shouldCancel);
}

bool sslReadU32(SSL *ssl, uint32_t &out, const std::function<bool()> &shouldCancel)
{
  char buf[4];
  if (!sslReadExact(ssl, buf, 4, shouldCancel)) {
    return false;
  }
  const char *p = buf;
  return readU32(p, buf + 4, out);
}

bool sslReadU64(SSL *ssl, uint64_t &out, const std::function<bool()> &shouldCancel)
{
  char buf[8];
  if (!sslReadExact(ssl, buf, 8, shouldCancel)) {
    return false;
  }
  const char *p = buf;
  return readU64(p, buf + 8, out);
}

bool isReservedWindowsName(const std::wstring &component)
{
  std::wstring stem = component;
  const size_t dot = stem.find(L'.');
  if (dot != std::wstring::npos) {
    stem.resize(dot);
  }
  std::wstring upper;
  upper.reserve(stem.size());
  for (wchar_t ch : stem) {
    upper.push_back(static_cast<wchar_t>(std::towupper(ch)));
  }

  if (upper == L"CON" || upper == L"PRN" || upper == L"AUX" || upper == L"NUL") {
    return true;
  }
  if (upper.size() == 4 && (upper.rfind(L"COM", 0) == 0 || upper.rfind(L"LPT", 0) == 0)) {
    return upper[3] >= L'1' && upper[3] <= L'9';
  }
  return false;
}

bool isRfc1918Ipv4(uint32_t ipHostOrder)
{
  const uint8_t a = static_cast<uint8_t>((ipHostOrder >> 24) & 0xff);
  const uint8_t b = static_cast<uint8_t>((ipHostOrder >> 16) & 0xff);
  if (a == 10) {
    return true;
  }
  if (a == 192 && b == 168) {
    return true;
  }
  if (a == 172 && b >= 16 && b <= 31) {
    return true;
  }
  return false;
}

bool isLinkLocalIpv4(uint32_t ipHostOrder)
{
  const uint8_t a = static_cast<uint8_t>((ipHostOrder >> 24) & 0xff);
  const uint8_t b = static_cast<uint8_t>((ipHostOrder >> 16) & 0xff);
  return a == 169 && b == 254;
}

void configureDataSocket(SOCKET sock)
{
  const int nodelay = 1;
  setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
  const DWORD timeout = static_cast<DWORD>(kSocketIoTimeoutMs);
  setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&timeout), sizeof(timeout));
  setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&timeout), sizeof(timeout));
  const int bufSize = kSocketBufferBytes;
  setsockopt(sock, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char *>(&bufSize), sizeof(bufSize));
  setsockopt(sock, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char *>(&bufSize), sizeof(bufSize));
}

SOCKET connectTcpWithTimeout(const std::string &ip, uint16_t port, int timeoutMs)
{
  struct sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
    return INVALID_SOCKET;
  }

  SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sock == INVALID_SOCKET) {
    return INVALID_SOCKET;
  }

  u_long nonBlocking = 1;
  if (ioctlsocket(sock, FIONBIO, &nonBlocking) != 0) {
    closesocket(sock);
    return INVALID_SOCKET;
  }

  const int rc = connect(sock, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
  if (rc == SOCKET_ERROR) {
    const int err = WSAGetLastError();
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
      closesocket(sock);
      return INVALID_SOCKET;
    }

    fd_set writeSet;
    fd_set exceptSet;
    FD_ZERO(&writeSet);
    FD_ZERO(&exceptSet);
    FD_SET(sock, &writeSet);
    FD_SET(sock, &exceptSet);

    timeval tv = {};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    const int sel = select(0, nullptr, &writeSet, &exceptSet, &tv);
    if (sel <= 0 || !FD_ISSET(sock, &writeSet)) {
      closesocket(sock);
      return INVALID_SOCKET;
    }

    int soError = 0;
    int soLen = sizeof(soError);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&soError), &soLen) != 0 || soError != 0) {
      closesocket(sock);
      return INVALID_SOCKET;
    }
  }

  u_long blocking = 0;
  if (ioctlsocket(sock, FIONBIO, &blocking) != 0) {
    closesocket(sock);
    return INVALID_SOCKET;
  }

  configureDataSocket(sock);
  return sock;
}

bool createEphemeralServerSslContext(SSL_CTX *&outCtx, std::array<uint8_t, 32> &outFingerprint)
{
  EVP_PKEY *pkey = EVP_EC_gen("P-256");
  if (pkey == nullptr) {
    LOG_WARN("file transfer: failed to generate ephemeral P-256 key");
    return false;
  }

  X509 *cert = X509_new();
  if (cert == nullptr) {
    EVP_PKEY_free(pkey);
    return false;
  }

  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(cert), 30L * 24 * 3600);
  X509_set_pubkey(cert, pkey);

  X509_NAME *name = X509_NAME_new();
  if (name != nullptr) {
    X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("DeskflowFileTransfer"), -1, -1, 0
    );
    X509_set_subject_name(cert, name);
    X509_set_issuer_name(cert, name);
    X509_NAME_free(name);
  }

  if (X509_sign(cert, pkey, EVP_sha256()) <= 0) {
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return false;
  }

  unsigned int digestLen = 0;
  if (X509_digest(cert, EVP_sha256(), outFingerprint.data(), &digestLen) <= 0 || digestLen != outFingerprint.size()) {
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return false;
  }

  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  if (ctx == nullptr) {
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return false;
  }

  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  if (SSL_CTX_use_certificate(ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
    SSL_CTX_free(ctx);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return false;
  }

  X509_free(cert);
  EVP_PKEY_free(pkey);
  outCtx = ctx;
  return true;
}

bool readFileIntoString(const std::wstring &path, uint64_t expectedSize, std::string &dst)
{
  HANDLE hFile = CreateFileW(
      path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr
  );
  if (hFile == INVALID_HANDLE_VALUE) {
    return false;
  }

  const size_t startSize = dst.size();
  std::vector<char> chunk(MSWindowsFileTransferManager::kStreamChunkBytes);
  uint64_t remaining = expectedSize;
  while (remaining > 0) {
    const DWORD toRead = static_cast<DWORD>(std::min<uint64_t>(remaining, chunk.size()));
    DWORD got = 0;
    if (!ReadFile(hFile, chunk.data(), toRead, &got, nullptr) || got == 0) {
      CloseHandle(hFile);
      dst.resize(startSize);
      return false;
    }
    dst.append(chunk.data(), got);
    remaining -= got;
  }

  CloseHandle(hFile);
  return true;
}

bool writeAllToFile(HANDLE hFile, const void *data, size_t len)
{
  const auto *ptr = static_cast<const char *>(data);
  size_t remaining = len;
  while (remaining > 0) {
    const DWORD toWrite =
        static_cast<DWORD>(std::min<size_t>(remaining, MSWindowsFileTransferManager::kStreamChunkBytes));
    DWORD written = 0;
    if (!WriteFile(hFile, ptr, toWrite, &written, nullptr) || written == 0) {
      return false;
    }
    ptr += written;
    remaining -= written;
  }
  return true;
}

std::wstring uniqueTopLevelName(const std::wstring &baseName, std::set<std::wstring> &usedLower)
{
  auto toLower = [](const std::wstring &s) {
    std::wstring r;
    r.reserve(s.size());
    for (wchar_t ch : s) {
      r.push_back(static_cast<wchar_t>(std::towlower(ch)));
    }
    return r;
  };

  if (usedLower.insert(toLower(baseName)).second) {
    return baseName;
  }

  const std::filesystem::path p(baseName);
  const std::wstring stem = p.stem().wstring();
  const std::wstring ext = p.extension().wstring();
  for (int suffix = 2; suffix < 10000; ++suffix) {
    const std::wstring candidate = stem + L"_" + std::to_wstring(suffix) + ext;
    if (usedLower.insert(toLower(candidate)).second) {
      return candidate;
    }
  }
  return baseName;
}

HANDLE createUtf16TextHandle(const std::wstring &wide)
{
  const size_t bytes = (wide.size() + 1) * sizeof(wchar_t);
  HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, bytes);
  if (hMem == nullptr) {
    return nullptr;
  }
  auto *dst = static_cast<wchar_t *>(GlobalLock(hMem));
  if (dst == nullptr) {
    GlobalFree(hMem);
    return nullptr;
  }
  std::memcpy(dst, wide.c_str(), bytes);
  GlobalUnlock(hMem);
  return hMem;
}

} // namespace

MSWindowsFileTransferManager &MSWindowsFileTransferManager::instance()
{
  static MSWindowsFileTransferManager s_instance;
  return s_instance;
}

MSWindowsFileTransferManager::~MSWindowsFileTransferManager()
{
  shutdown();
}

void MSWindowsFileTransferManager::shutdown()
{
  // Signal cancellation and stop delayed clipboard-owner window thread
  m_offerGeneration.fetch_add(1);
  m_cancelPull.store(true);

  {
    std::scoped_lock lock(m_clipThreadMutex);
    if (m_clipWindow != nullptr) {
      PostMessageW(m_clipWindow, kMsgQuitWindow, 0, 0);
    }
    if (m_clipThread.joinable()) {
      m_clipThread.join();
    }
    m_clipWindow = nullptr;
  }

  // Stop ephemeral LAN TLS server
  m_serverStop.store(true);
  {
    std::scoped_lock lock(m_serverMutex);
    if (m_listenSocket != static_cast<uintptr_t>(INVALID_SOCKET)) {
      closesocket(static_cast<SOCKET>(m_listenSocket));
      m_listenSocket = static_cast<uintptr_t>(INVALID_SOCKET);
    }
    if (m_serverThread.joinable()) {
      m_serverThread.join();
    }
    for (int i = 0; i < 60 && m_activeServerWorkers.load() > 0; ++i) {
      Sleep(50);
    }
    if (m_sslServerCtx != nullptr) {
      SSL_CTX_free(static_cast<SSL_CTX *>(m_sslServerCtx));
      m_sslServerCtx = nullptr;
    }
    m_serverPort = 0;
  }

  {
    std::scoped_lock lock(m_offersMutex);
    m_outgoingOffers.clear();
  }

  {
    std::scoped_lock lock(m_wsaMutex);
    if (m_wsaInitialized) {
      WSACleanup();
      m_wsaInitialized = false;
    }
  }
}

void MSWindowsFileTransferManager::setMaxClipboardSizeKB(size_t maxClipboardSizeKB)
{
  std::scoped_lock lock(m_configMutex);
  m_maxClipboardSizeKB = maxClipboardSizeKB;
}

void MSWindowsFileTransferManager::setInlineThresholdOverrideForTests(uint64_t thresholdBytes)
{
  std::scoped_lock lock(m_configMutex);
  m_inlineThresholdOverride = thresholdBytes;
}

void MSWindowsFileTransferManager::setStagingRootForTests(const std::filesystem::path &root)
{
  std::scoped_lock lock(m_configMutex);
  m_stagingRootOverride = root;
  m_cleanedStartup = true;
}

void MSWindowsFileTransferManager::setIncludeLoopbackForTests(bool enable)
{
  std::scoped_lock lock(m_configMutex);
  m_includeLoopbackForTests = enable;
}

uint64_t MSWindowsFileTransferManager::effectiveInlineThresholdBytes() const
{
  std::scoped_lock lock(m_configMutex);
  if (m_inlineThresholdOverride > 0) {
    return m_inlineThresholdOverride;
  }
  if (m_maxClipboardSizeKB <= 2048) {
    return 0;
  }
  const uint64_t safeCap = static_cast<uint64_t>(m_maxClipboardSizeKB - 2048) * 1024ULL;
  return std::min<uint64_t>(kDefaultInlineThresholdBytes, safeCap);
}

std::string MSWindowsFileTransferManager::wideToUtf8(const std::wstring &wide)
{
  if (wide.empty()) {
    return {};
  }
  const int needed =
      WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
  if (needed <= 0) {
    return {};
  }
  std::string out(static_cast<size_t>(needed), '\0');
  WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
  return out;
}

std::wstring MSWindowsFileTransferManager::utf8ToWide(const std::string &utf8)
{
  if (utf8.empty()) {
    return {};
  }
  const int needed =
      MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  if (needed <= 0) {
    return {};
  }
  std::wstring out(static_cast<size_t>(needed), L'\0');
  MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
  return out;
}

bool MSWindowsFileTransferManager::sanitizeRelativePath(const std::string &utf8RelPath, std::wstring &outSafeRelative)
{
  outSafeRelative.clear();
  if (utf8RelPath.empty() || utf8RelPath.size() > kMaxPathBytes) {
    return false;
  }
  if (utf8RelPath.find('\0') != std::string::npos || utf8RelPath.find(':') != std::string::npos) {
    return false;
  }

  const std::wstring wide = utf8ToWide(utf8RelPath);
  if (wide.empty()) {
    return false;
  }

  std::filesystem::path combined;
  size_t pos = 0;
  while (pos <= wide.size()) {
    const size_t sep = wide.find_first_of(L"/\\", pos);
    const std::wstring part = (sep == std::wstring::npos) ? wide.substr(pos) : wide.substr(pos, sep - pos);
    if (part.empty() || part == L"." || part == L"..") {
      return false;
    }
    if (part.back() == L' ' || part.back() == L'.') {
      return false;
    }
    if (isReservedWindowsName(part)) {
      return false;
    }
    for (wchar_t ch : part) {
      if (ch < 0x20 || ch == L'<' || ch == L'>' || ch == L':' || ch == L'"' || ch == L'|' || ch == L'?' || ch == L'*') {
        return false;
      }
    }
    combined /= part;
    if (sep == std::wstring::npos) {
      break;
    }
    pos = sep + 1;
  }

  if (combined.empty() || combined.is_absolute() || combined.has_root_name() || combined.has_root_directory()) {
    return false;
  }
  outSafeRelative = combined.wstring();
  return true;
}

std::vector<std::wstring> MSWindowsFileTransferManager::readPathsFromHDrop(HANDLE hDrop)
{
  std::vector<std::wstring> paths;
  if (hDrop == nullptr) {
    return paths;
  }
  auto drop = static_cast<HDROP>(hDrop);
  const UINT count = DragQueryFileW(drop, 0xFFFFFFFFU, nullptr, 0);
  if (count == 0 || count > kMaxTopLevelItems) {
    return paths;
  }

  paths.reserve(count);
  for (UINT i = 0; i < count; ++i) {
    const UINT len = DragQueryFileW(drop, i, nullptr, 0);
    if (len == 0) {
      continue;
    }
    std::wstring buf(len + 1, L'\0');
    const UINT copied = DragQueryFileW(drop, i, buf.data(), len + 1);
    if (copied > 0) {
      buf.resize(copied);
      paths.push_back(std::move(buf));
    }
  }
  return paths;
}

HANDLE MSWindowsFileTransferManager::createDropFilesHandle(const std::vector<std::wstring> &paths)
{
  if (paths.empty()) {
    return nullptr;
  }

  size_t totalChars = 1; // final double-null terminator
  for (const auto &p : paths) {
    totalChars += p.size() + 1;
  }

  const size_t totalBytes = sizeof(DROPFILES) + totalChars * sizeof(wchar_t);
  HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT | GMEM_DDESHARE, totalBytes);
  if (hMem == nullptr) {
    return nullptr;
  }

  auto *raw = static_cast<uint8_t *>(GlobalLock(hMem));
  if (raw == nullptr) {
    GlobalFree(hMem);
    return nullptr;
  }

  auto *df = reinterpret_cast<DROPFILES *>(raw);
  df->pFiles = sizeof(DROPFILES);
  df->pt.x = 0;
  df->pt.y = 0;
  df->fNC = FALSE;
  df->fWide = TRUE;

  auto *dst = reinterpret_cast<wchar_t *>(raw + sizeof(DROPFILES));
  for (const auto &p : paths) {
    std::memcpy(dst, p.c_str(), (p.size() + 1) * sizeof(wchar_t));
    dst += p.size() + 1;
  }
  *dst = L'\0';

  GlobalUnlock(hMem);
  return hMem;
}

HANDLE MSWindowsFileTransferManager::createDropEffectHandle(DWORD effect)
{
  HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, sizeof(DWORD));
  if (hMem == nullptr) {
    return nullptr;
  }
  auto *dst = static_cast<DWORD *>(GlobalLock(hMem));
  if (dst == nullptr) {
    GlobalFree(hMem);
    return nullptr;
  }
  *dst = effect;
  GlobalUnlock(hMem);
  return hMem;
}

UINT MSWindowsFileTransferManager::getPreferredDropEffectFormat()
{
  static UINT s_format = 0;
  if (s_format == 0) {
    s_format = RegisterClipboardFormatW(L"Preferred DropEffect");
  }
  return s_format;
}

bool MSWindowsFileTransferManager::isInlinePayload(const std::string &payload)
{
  return payload.size() >= 8 && std::memcmp(payload.data(), kDfilMagic, 4) == 0 &&
         static_cast<uint8_t>(payload[4]) == kWireVersion && static_cast<uint8_t>(payload[5]) == kModeInline;
}

bool MSWindowsFileTransferManager::isLanRefPayload(const std::string &payload)
{
  return payload.size() >= 8 && std::memcmp(payload.data(), kDfilMagic, 4) == 0 &&
         static_cast<uint8_t>(payload[4]) == kWireVersion && static_cast<uint8_t>(payload[5]) == kModeLanRef;
}

std::string MSWindowsFileTransferManager::serializeFromHDrop(HANDLE hDrop)
{
  const auto paths = readPathsFromHDrop(hDrop);
  if (paths.empty()) {
    return {};
  }
  return serializeFromPaths(paths);
}

std::string MSWindowsFileTransferManager::serializeFromPaths(const std::vector<std::wstring> &paths)
{
  if (paths.empty()) {
    return {};
  }

  std::vector<std::string> topLevelNames;
  std::vector<StagedEntry> entries;
  std::set<std::wstring> usedTopNames;
  uint64_t totalBytes = 0;

  for (const auto &rawPath : paths) {
    if (entries.size() >= kMaxEntryCount) {
      LOG_WARN("file transfer: reached max entry count (%u), truncating scan", kMaxEntryCount);
      break;
    }

    const DWORD attrs = GetFileAttributesW(rawPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      continue;
    }

    const std::filesystem::path fsPath(rawPath);
    const std::wstring rawBase = fsPath.filename().wstring();
    if (rawBase.empty() || rawBase == L"." || rawBase == L"..") {
      continue;
    }

    const std::wstring topWide = uniqueTopLevelName(rawBase, usedTopNames);
    const std::string topUtf8 = wideToUtf8(topWide);
    std::wstring validated;
    if (!sanitizeRelativePath(topUtf8, validated)) {
      continue;
    }

    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
      std::error_code ec;
      const uint64_t fsize = std::filesystem::file_size(fsPath, ec);
      if (ec) {
        continue;
      }
      topLevelNames.push_back(topUtf8);
      entries.push_back(StagedEntry{false, topUtf8, rawPath, fsize});
      totalBytes += fsize;
    } else {
      topLevelNames.push_back(topUtf8);
      entries.push_back(StagedEntry{true, topUtf8, rawPath, 0});

      std::error_code iterEc;
      std::filesystem::recursive_directory_iterator it(
          fsPath, std::filesystem::directory_options::skip_permission_denied, iterEc
      );
      std::filesystem::recursive_directory_iterator end;
      while (!iterEc && it != end) {
        if (entries.size() >= kMaxEntryCount) {
          LOG_WARN("file transfer: reached max entry count (%u) inside folder", kMaxEntryCount);
          break;
        }
        std::error_code ec;
        const auto &cur = *it;
        if (cur.is_symlink(ec) || ec) {
          it.disable_recursion_pending();
          it.increment(iterEc);
          continue;
        }

        const std::filesystem::path rel = std::filesystem::relative(cur.path(), fsPath, ec);
        if (ec || rel.empty()) {
          it.increment(iterEc);
          continue;
        }

        std::string relUtf8 = topUtf8 + "/" + wideToUtf8(rel.generic_wstring());
        std::wstring checkSafe;
        if (!sanitizeRelativePath(relUtf8, checkSafe)) {
          it.increment(iterEc);
          continue;
        }

        if (cur.is_directory(ec) && !ec) {
          entries.push_back(StagedEntry{true, std::move(relUtf8), cur.path().wstring(), 0});
        } else if (cur.is_regular_file(ec) && !ec) {
          const uint64_t fsize = cur.file_size(ec);
          if (!ec) {
            entries.push_back(StagedEntry{false, std::move(relUtf8), cur.path().wstring(), fsize});
            totalBytes += fsize;
          }
        }
        it.increment(iterEc);
      }
    }
  }

  if (entries.empty() || topLevelNames.empty()) {
    return {};
  }

  // Estimate inline payload size to decide Inline (<= 50 MiB) vs LAN TLS (> 50 MiB)
  const uint64_t threshold = effectiveInlineThresholdBytes();
  uint64_t estimatedInlineSize = 8 + 4 + 4;
  for (const auto &name : topLevelNames) {
    estimatedInlineSize += 4 + name.size();
  }
  for (const auto &e : entries) {
    estimatedInlineSize += 1 + 4 + e.relPathUtf8.size() + 8 + e.fileSize;
  }

  if (totalBytes <= threshold && estimatedInlineSize <= kMaxInlinePayloadBytes) {
    std::string payload;
    payload.reserve(static_cast<size_t>(estimatedInlineSize));
    payload.append(kDfilMagic, 4);
    appendU8(payload, kWireVersion);
    appendU8(payload, kModeInline);
    appendU16(payload, 0);

    appendU32(payload, static_cast<uint32_t>(topLevelNames.size()));
    for (const auto &name : topLevelNames) {
      appendU32(payload, static_cast<uint32_t>(name.size()));
      payload.append(name);
    }

    appendU32(payload, static_cast<uint32_t>(entries.size()));
    for (const auto &e : entries) {
      appendU8(payload, e.isDir ? 1 : 0);
      appendU32(payload, static_cast<uint32_t>(e.relPathUtf8.size()));
      payload.append(e.relPathUtf8);
      appendU64(payload, e.isDir ? 0ULL : e.fileSize);
      if (!e.isDir && e.fileSize > 0) {
        if (!readFileIntoString(e.sourcePath, e.fileSize, payload)) {
          LOG_WARN("file transfer: failed to read file inline (%s)", e.relPathUtf8.c_str());
          return {};
        }
      }
    }

    LOG_INFO(
        "clipboard files packed inline: %zu top-level (%zu entries), %llu bytes", topLevelNames.size(), entries.size(),
        static_cast<unsigned long long>(totalBytes)
    );
    return payload;
  }

  // Large files/folders (> 50 MiB): register on ephemeral local LAN TLS server and send tiny reference
  uint16_t port = 0;
  std::array<uint8_t, 32> certSha256 = {};
  if (!ensureTlsServerRunning(port, certSha256)) {
    LOG_WARN("file transfer: failed to start LAN TLS server");
    return {};
  }

  const auto hosts = collectLocalCandidateHosts();
  if (hosts.empty()) {
    LOG_WARN("file transfer: no active LAN IPv4 addresses available");
    return {};
  }

  OutgoingOffer offer;
  if (RAND_bytes(offer.token.data(), static_cast<int>(offer.token.size())) != 1) {
    LOG_WARN("file transfer: RAND_bytes failed");
    return {};
  }
  offer.topLevelNames = topLevelNames;
  offer.entries = std::move(entries);
  offer.totalBytes = totalBytes;
  offer.createdAt = std::chrono::steady_clock::now();

  const std::array<uint8_t, 32> tokenCopy = offer.token;
  {
    std::scoped_lock lock(m_offersMutex);
    const auto now = std::chrono::steady_clock::now();
    while (!m_outgoingOffers.empty() && (now - m_outgoingOffers.front().createdAt) > kOfferTtl) {
      m_outgoingOffers.pop_front();
    }
    while (m_outgoingOffers.size() >= kMaxOutgoingOffers) {
      m_outgoingOffers.pop_front();
    }
    m_outgoingOffers.push_back(std::move(offer));
  }

  std::string payload;
  payload.reserve(256);
  payload.append(kDfilMagic, 4);
  appendU8(payload, kWireVersion);
  appendU8(payload, kModeLanRef);
  appendU16(payload, 0);
  appendU16(payload, port);
  payload.append(reinterpret_cast<const char *>(tokenCopy.data()), tokenCopy.size());
  payload.append(reinterpret_cast<const char *>(certSha256.data()), certSha256.size());
  appendU64(payload, totalBytes);

  const uint32_t hostCount = static_cast<uint32_t>(std::min<size_t>(hosts.size(), kMaxHosts));
  appendU32(payload, hostCount);
  for (uint32_t i = 0; i < hostCount; ++i) {
    appendU16(payload, static_cast<uint16_t>(hosts[i].size()));
    payload.append(hosts[i]);
  }

  appendU32(payload, static_cast<uint32_t>(topLevelNames.size()));
  for (const auto &name : topLevelNames) {
    appendU32(payload, static_cast<uint32_t>(name.size()));
    payload.append(name);
  }

  LOG_INFO(
      "clipboard files advertised via LAN TLS: %zu top-level, %.2f MB, port=%u, hosts=%u", topLevelNames.size(),
      static_cast<double>(totalBytes) / (1024.0 * 1024.0), port, hostCount
  );
  return payload;
}

bool MSWindowsFileTransferManager::extractInlinePayload(
    const std::string &payload, std::vector<std::wstring> &outTopLevelPaths
)
{
  outTopLevelPaths.clear();
  if (!isInlinePayload(payload)) {
    return false;
  }

  const char *ptr = payload.data() + 8;
  const char *const end = payload.data() + payload.size();

  uint32_t topCount = 0;
  if (!readU32(ptr, end, topCount) || topCount == 0 || topCount > kMaxTopLevelItems) {
    return false;
  }

  std::vector<std::wstring> safeTopNames;
  safeTopNames.reserve(topCount);
  for (uint32_t i = 0; i < topCount; ++i) {
    std::string topUtf8;
    std::wstring safeTop;
    if (!readStringU32(ptr, end, topUtf8, kMaxPathBytes) || !sanitizeRelativePath(topUtf8, safeTop)) {
      LOG_WARN("file transfer: rejected invalid top-level name in inline bundle");
      return false;
    }
    safeTopNames.push_back(std::move(safeTop));
  }

  uint32_t entryCount = 0;
  if (!readU32(ptr, end, entryCount) || entryCount == 0 || entryCount > kMaxEntryCount) {
    return false;
  }

  const std::filesystem::path transferDir = createTransferDirectory();
  if (transferDir.empty()) {
    LOG_WARN("file transfer: failed to create staging directory");
    return false;
  }

  uint64_t totalWritten = 0;
  for (uint32_t i = 0; i < entryCount; ++i) {
    uint8_t isDir = 0;
    std::string relUtf8;
    uint64_t dataLen = 0;
    std::wstring safeRel;
    if (!readU8(ptr, end, isDir) || !readStringU32(ptr, end, relUtf8, kMaxPathBytes) || !readU64(ptr, end, dataLen) ||
        !sanitizeRelativePath(relUtf8, safeRel)) {
      std::error_code ec;
      std::filesystem::remove_all(transferDir, ec);
      return false;
    }

    const std::filesystem::path targetPath = transferDir / safeRel;
    std::error_code ec;
    if (isDir != 0) {
      if (dataLen != 0) {
        std::filesystem::remove_all(transferDir, ec);
        return false;
      }
      std::filesystem::create_directories(targetPath, ec);
      if (ec) {
        std::filesystem::remove_all(transferDir, ec);
        return false;
      }
    } else {
      if (static_cast<uint64_t>(end - ptr) < dataLen) {
        std::filesystem::remove_all(transferDir, ec);
        return false;
      }
      std::filesystem::create_directories(targetPath.parent_path(), ec);
      HANDLE hFile =
          CreateFileW(targetPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
      if (hFile == INVALID_HANDLE_VALUE) {
        std::filesystem::remove_all(transferDir, ec);
        return false;
      }
      const bool ok = (dataLen == 0) || writeAllToFile(hFile, ptr, static_cast<size_t>(dataLen));
      CloseHandle(hFile);
      if (!ok) {
        std::filesystem::remove_all(transferDir, ec);
        return false;
      }
      ptr += dataLen;
      totalWritten += dataLen;
    }
  }

  outTopLevelPaths.reserve(safeTopNames.size());
  for (const auto &name : safeTopNames) {
    outTopLevelPaths.push_back((transferDir / name).wstring());
  }

  LOG_INFO(
      "clipboard files extracted inline: %zu top-level (%u entries), %llu bytes -> %s", outTopLevelPaths.size(),
      entryCount, static_cast<unsigned long long>(totalWritten), wideToUtf8(transferDir.wstring()).c_str()
  );
  return true;
}

bool MSWindowsFileTransferManager::parseLanRefPayload(const std::string &payload, LanOffer &outOffer)
{
  outOffer = LanOffer{};
  if (!isLanRefPayload(payload)) {
    return false;
  }

  const char *ptr = payload.data() + 8;
  const char *const end = payload.data() + payload.size();

  if (!readU16(ptr, end, outOffer.port) || outOffer.port == 0) {
    return false;
  }
  if (!readBytes(ptr, end, outOffer.token.data(), outOffer.token.size())) {
    return false;
  }
  if (!readBytes(ptr, end, outOffer.certSha256.data(), outOffer.certSha256.size())) {
    return false;
  }
  if (!readU64(ptr, end, outOffer.totalBytes)) {
    return false;
  }

  uint32_t hostCount = 0;
  if (!readU32(ptr, end, hostCount) || hostCount == 0 || hostCount > kMaxHosts) {
    return false;
  }
  outOffer.hosts.reserve(hostCount);
  for (uint32_t i = 0; i < hostCount; ++i) {
    std::string host;
    if (!readStringU16(ptr, end, host, 64) || host.empty()) {
      return false;
    }
    outOffer.hosts.push_back(std::move(host));
  }

  uint32_t topCount = 0;
  if (!readU32(ptr, end, topCount) || topCount == 0 || topCount > kMaxTopLevelItems) {
    return false;
  }
  outOffer.topLevelNames.reserve(topCount);
  for (uint32_t i = 0; i < topCount; ++i) {
    std::string name;
    std::wstring validated;
    if (!readStringU32(ptr, end, name, kMaxPathBytes) || !sanitizeRelativePath(name, validated)) {
      return false;
    }
    outOffer.topLevelNames.push_back(std::move(name));
  }

  return true;
}

bool MSWindowsFileTransferManager::ensureWinsockInitialized()
{
  std::scoped_lock lock(m_wsaMutex);
  if (m_wsaInitialized) {
    return true;
  }
  WSADATA wsaData = {};
  if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
    LOG_WARN("file transfer: WSAStartup failed");
    return false;
  }
  m_wsaInitialized = true;
  return true;
}

bool MSWindowsFileTransferManager::ensureTlsServerRunning(uint16_t &outPort, std::array<uint8_t, 32> &outCertSha256)
{
  if (!ensureWinsockInitialized()) {
    return false;
  }

  std::scoped_lock lock(m_serverMutex);
  if (m_listenSocket != static_cast<uintptr_t>(INVALID_SOCKET) && m_serverPort != 0 && m_sslServerCtx != nullptr &&
      !m_serverStop.load()) {
    outPort = m_serverPort;
    outCertSha256 = m_serverCertSha256;
    return true;
  }

  m_serverStop.store(false);

  SSL_CTX *ctx = nullptr;
  std::array<uint8_t, 32> fingerprint = {};
  if (!createEphemeralServerSslContext(ctx, fingerprint)) {
    return false;
  }

  SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sock == INVALID_SOCKET) {
    SSL_CTX_free(ctx);
    return false;
  }

  const int reuse = 1;
  setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char *>(&reuse), sizeof(reuse));

  struct sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = 0;

  if (bind(sock, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) == SOCKET_ERROR ||
      listen(sock, 8) == SOCKET_ERROR) {
    closesocket(sock);
    SSL_CTX_free(ctx);
    return false;
  }

  int addrLen = sizeof(addr);
  if (getsockname(sock, reinterpret_cast<sockaddr *>(&addr), &addrLen) == SOCKET_ERROR) {
    closesocket(sock);
    SSL_CTX_free(ctx);
    return false;
  }

  m_sslServerCtx = ctx;
  m_listenSocket = static_cast<uintptr_t>(sock);
  m_serverPort = ntohs(addr.sin_port);
  m_serverCertSha256 = fingerprint;
  m_serverThread = std::thread(&MSWindowsFileTransferManager::serverAcceptLoop, this);

  outPort = m_serverPort;
  outCertSha256 = m_serverCertSha256;
  LOG_INFO("file transfer: started ephemeral LAN TLS server on port %u", m_serverPort);
  return true;
}

void MSWindowsFileTransferManager::serverAcceptLoop()
{
  while (!m_serverStop.load()) {
    SOCKET listenSock = INVALID_SOCKET;
    {
      std::scoped_lock lock(m_serverMutex);
      listenSock = static_cast<SOCKET>(m_listenSocket);
    }
    if (listenSock == INVALID_SOCKET) {
      break;
    }

    fd_set readSet;
    FD_ZERO(&readSet);
    FD_SET(listenSock, &readSet);

    timeval tv = {};
    tv.tv_sec = 0;
    tv.tv_usec = 250 * 1000;

    const int ready = select(0, &readSet, nullptr, nullptr, &tv);
    if (ready <= 0) {
      continue;
    }

    SOCKET clientSock = accept(listenSock, nullptr, nullptr);
    if (clientSock == INVALID_SOCKET) {
      continue;
    }

    if (m_activeServerWorkers.load() >= kMaxConcurrentWorkers) {
      closesocket(clientSock);
      continue;
    }

    m_activeServerWorkers.fetch_add(1);
    std::thread([this, handle = static_cast<uintptr_t>(clientSock)]() {
      handleIncomingClient(handle);
      m_activeServerWorkers.fetch_sub(1);
    }).detach();
  }
}

void MSWindowsFileTransferManager::handleIncomingClient(uintptr_t clientSockHandle)
{
  SOCKET sock = static_cast<SOCKET>(clientSockHandle);
  configureDataSocket(sock);

  SSL_CTX *ctx = nullptr;
  {
    std::scoped_lock lock(m_serverMutex);
    ctx = static_cast<SSL_CTX *>(m_sslServerCtx);
  }
  if (ctx == nullptr) {
    closesocket(sock);
    return;
  }

  SSL *ssl = SSL_new(ctx);
  if (ssl == nullptr) {
    closesocket(sock);
    return;
  }
  SSL_set_fd(ssl, static_cast<int>(sock));

  const auto shouldCancel = [this]() { return m_serverStop.load(); };

  auto cleanup = [&]() {
    SSL_shutdown(ssl);
    SSL_free(ssl);
    closesocket(sock);
  };

  if (SSL_accept(ssl) != 1) {
    cleanup();
    return;
  }

  char req[37];
  if (!sslReadExact(ssl, req, sizeof(req), shouldCancel)) {
    cleanup();
    return;
  }
  if (std::memcmp(req, kDfstMagic, 4) != 0 || static_cast<uint8_t>(req[4]) != kWireVersion) {
    sslWriteU8(ssl, 1, shouldCancel);
    cleanup();
    return;
  }

  OutgoingOffer matched;
  bool found = false;
  {
    std::scoped_lock lock(m_offersMutex);
    const auto now = std::chrono::steady_clock::now();
    for (auto it = m_outgoingOffers.rbegin(); it != m_outgoingOffers.rend(); ++it) {
      if ((now - it->createdAt) <= kOfferTtl && CRYPTO_memcmp(it->token.data(), req + 5, it->token.size()) == 0) {
        matched = *it;
        found = true;
        break;
      }
    }
  }

  if (!found) {
    LOG_WARN("file transfer: rejected LAN request (invalid or expired token)");
    sslWriteU8(ssl, 1, shouldCancel);
    cleanup();
    return;
  }

  if (!sslWriteU8(ssl, 0, shouldCancel)) {
    cleanup();
    return;
  }

  if (!sslWriteU32(ssl, static_cast<uint32_t>(matched.topLevelNames.size()), shouldCancel)) {
    cleanup();
    return;
  }
  for (const auto &name : matched.topLevelNames) {
    if (!sslWriteU32(ssl, static_cast<uint32_t>(name.size()), shouldCancel) ||
        !sslWriteAll(ssl, name.data(), name.size(), shouldCancel)) {
      cleanup();
      return;
    }
  }

  if (!sslWriteU32(ssl, static_cast<uint32_t>(matched.entries.size()), shouldCancel)) {
    cleanup();
    return;
  }

  std::vector<char> chunk(kStreamChunkBytes);
  for (const auto &e : matched.entries) {
    if (!sslWriteU8(ssl, e.isDir ? 1 : 0, shouldCancel) ||
        !sslWriteU32(ssl, static_cast<uint32_t>(e.relPathUtf8.size()), shouldCancel) ||
        !sslWriteAll(ssl, e.relPathUtf8.data(), e.relPathUtf8.size(), shouldCancel) ||
        !sslWriteU64(ssl, e.isDir ? 0ULL : e.fileSize, shouldCancel)) {
      cleanup();
      return;
    }

    if (!e.isDir && e.fileSize > 0) {
      HANDLE hFile = CreateFileW(
          e.sourcePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr
      );
      if (hFile == INVALID_HANDLE_VALUE) {
        LOG_WARN("file transfer: sender could not open %s", e.relPathUtf8.c_str());
        cleanup();
        return;
      }

      uint64_t remaining = e.fileSize;
      while (remaining > 0) {
        if (shouldCancel()) {
          CloseHandle(hFile);
          cleanup();
          return;
        }
        const DWORD toRead = static_cast<DWORD>(std::min<uint64_t>(remaining, chunk.size()));
        DWORD got = 0;
        if (!ReadFile(hFile, chunk.data(), toRead, &got, nullptr) || got == 0) {
          CloseHandle(hFile);
          cleanup();
          return;
        }
        if (!sslWriteAll(ssl, chunk.data(), got, shouldCancel)) {
          CloseHandle(hFile);
          cleanup();
          return;
        }
        remaining -= got;
      }
      CloseHandle(hFile);
    }
  }

  LOG_INFO(
      "file transfer: streamed %zu entries (%.2f MB) over LAN TLS", matched.entries.size(),
      static_cast<double>(matched.totalBytes) / (1024.0 * 1024.0)
  );
  cleanup();
}

bool MSWindowsFileTransferManager::pullLanOfferToStaging(
    const LanOffer &offer, std::vector<std::wstring> &outTopLevelPaths, const std::atomic<bool> *cancelFlag
)
{
  const auto shouldCancel = [cancelFlag, this]() {
    return m_serverStop.load() || (cancelFlag != nullptr && cancelFlag->load());
  };
  return pullLanOfferInternal(offer, outTopLevelPaths, shouldCancel);
}

bool MSWindowsFileTransferManager::pullLanOfferInternal(
    const LanOffer &offer, std::vector<std::wstring> &outTopLevelPaths, const std::function<bool()> &shouldCancel
)
{
  outTopLevelPaths.clear();
  if (offer.port == 0 || offer.hosts.empty()) {
    return false;
  }
  if (!ensureWinsockInitialized()) {
    return false;
  }

  const auto orderedHosts = prioritizeCandidateHosts(offer.hosts);

  SOCKET sock = INVALID_SOCKET;
  std::string connectedHost;
  for (const auto &host : orderedHosts) {
    if (shouldCancel && shouldCancel()) {
      return false;
    }
    sock = connectTcpWithTimeout(host, offer.port, kConnectTimeoutMs);
    if (sock != INVALID_SOCKET) {
      connectedHost = host;
      break;
    }
  }

  if (sock == INVALID_SOCKET) {
    LOG_WARN("file transfer: could not connect to sender on any LAN address (port=%u)", offer.port);
    return false;
  }

  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == nullptr) {
    closesocket(sock);
    return false;
  }
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

  SSL *ssl = SSL_new(ctx);
  if (ssl == nullptr) {
    SSL_CTX_free(ctx);
    closesocket(sock);
    return false;
  }
  SSL_set_fd(ssl, static_cast<int>(sock));

  auto cleanupConn = [&]() {
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    closesocket(sock);
  };

  if (SSL_connect(ssl) != 1) {
    LOG_WARN("file transfer: TLS handshake failed with %s:%u", connectedHost.c_str(), offer.port);
    cleanupConn();
    return false;
  }

  X509 *peerCert = SSL_get1_peer_certificate(ssl);
  if (peerCert == nullptr) {
    LOG_WARN("file transfer: sender presented no TLS certificate");
    cleanupConn();
    return false;
  }

  std::array<uint8_t, 32> peerDigest = {};
  unsigned int digestLen = 0;
  const bool digestOk = (X509_digest(peerCert, EVP_sha256(), peerDigest.data(), &digestLen) > 0) &&
                        (digestLen == peerDigest.size()) &&
                        (CRYPTO_memcmp(peerDigest.data(), offer.certSha256.data(), peerDigest.size()) == 0);
  X509_free(peerCert);
  if (!digestOk) {
    LOG_WARN("file transfer: sender TLS certificate fingerprint mismatch");
    cleanupConn();
    return false;
  }

  char req[37];
  std::memcpy(req, kDfstMagic, 4);
  req[4] = static_cast<char>(kWireVersion);
  std::memcpy(req + 5, offer.token.data(), offer.token.size());
  if (!sslWriteAll(ssl, req, sizeof(req), shouldCancel)) {
    cleanupConn();
    return false;
  }

  uint8_t status = 1;
  if (!sslReadU8(ssl, status, shouldCancel) || status != 0) {
    LOG_WARN("file transfer: sender rejected LAN token (status=%u)", status);
    cleanupConn();
    return false;
  }

  uint32_t topCount = 0;
  if (!sslReadU32(ssl, topCount, shouldCancel) || topCount == 0 || topCount > kMaxTopLevelItems) {
    cleanupConn();
    return false;
  }

  std::vector<std::wstring> safeTopNames;
  safeTopNames.reserve(topCount);
  for (uint32_t i = 0; i < topCount; ++i) {
    uint32_t nameLen = 0;
    if (!sslReadU32(ssl, nameLen, shouldCancel) || nameLen == 0 || nameLen > kMaxPathBytes) {
      cleanupConn();
      return false;
    }
    std::string topUtf8(nameLen, '\0');
    std::wstring safeTop;
    if (!sslReadExact(ssl, topUtf8.data(), nameLen, shouldCancel) || !sanitizeRelativePath(topUtf8, safeTop)) {
      cleanupConn();
      return false;
    }
    safeTopNames.push_back(std::move(safeTop));
  }

  uint32_t entryCount = 0;
  if (!sslReadU32(ssl, entryCount, shouldCancel) || entryCount == 0 || entryCount > kMaxEntryCount) {
    cleanupConn();
    return false;
  }

  const std::filesystem::path transferDir = createTransferDirectory();
  if (transferDir.empty()) {
    cleanupConn();
    return false;
  }

  auto abortTransfer = [&]() {
    cleanupConn();
    std::error_code ec;
    std::filesystem::remove_all(transferDir, ec);
  };

  const auto startTime = std::chrono::steady_clock::now();
  uint64_t totalReceived = 0;
  std::vector<char> chunk(kStreamChunkBytes);

  for (uint32_t i = 0; i < entryCount; ++i) {
    uint8_t isDir = 0;
    uint32_t relLen = 0;
    uint64_t fileSize = 0;
    if (!sslReadU8(ssl, isDir, shouldCancel) || !sslReadU32(ssl, relLen, shouldCancel) || relLen == 0 ||
        relLen > kMaxPathBytes) {
      abortTransfer();
      return false;
    }

    std::string relUtf8(relLen, '\0');
    std::wstring safeRel;
    if (!sslReadExact(ssl, relUtf8.data(), relLen, shouldCancel) || !sslReadU64(ssl, fileSize, shouldCancel) ||
        !sanitizeRelativePath(relUtf8, safeRel)) {
      abortTransfer();
      return false;
    }

    const std::filesystem::path targetPath = transferDir / safeRel;
    std::error_code ec;
    if (isDir != 0) {
      if (fileSize != 0) {
        abortTransfer();
        return false;
      }
      std::filesystem::create_directories(targetPath, ec);
      if (ec) {
        abortTransfer();
        return false;
      }
    } else {
      std::filesystem::create_directories(targetPath.parent_path(), ec);
      HANDLE hFile =
          CreateFileW(targetPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
      if (hFile == INVALID_HANDLE_VALUE) {
        abortTransfer();
        return false;
      }

      uint64_t remaining = fileSize;
      while (remaining > 0) {
        if (shouldCancel && shouldCancel()) {
          CloseHandle(hFile);
          abortTransfer();
          return false;
        }
        const size_t toRead = static_cast<size_t>(std::min<uint64_t>(remaining, chunk.size()));
        if (!sslReadExact(ssl, chunk.data(), toRead, shouldCancel) || !writeAllToFile(hFile, chunk.data(), toRead)) {
          CloseHandle(hFile);
          abortTransfer();
          return false;
        }
        remaining -= toRead;
        totalReceived += toRead;
      }
      CloseHandle(hFile);
    }
  }

  cleanupConn();

  outTopLevelPaths.reserve(safeTopNames.size());
  for (const auto &name : safeTopNames) {
    outTopLevelPaths.push_back((transferDir / name).wstring());
  }

  const double elapsedSec =
      std::max(0.001, std::chrono::duration<double>(std::chrono::steady_clock::now() - startTime).count());
  const double mb = static_cast<double>(totalReceived) / (1024.0 * 1024.0);
  LOG_INFO(
      "LAN file transfer complete from %s:%u: %zu top-level (%u entries), %.2f MB in %.2fs (%.1f MB/s)",
      connectedHost.c_str(), offer.port, outTopLevelPaths.size(), entryCount, mb, elapsedSec, mb / elapsedSec
  );
  return true;
}

bool MSWindowsFileTransferManager::stageDelayedLanOffer(const std::string &payload, const std::string &optionalUtf8Text)
{
  LanOffer parsed;
  if (!parseLanRefPayload(payload, parsed)) {
    return false;
  }

  if (!ensureClipWindowThreadRunning()) {
    return false;
  }

  const uint64_t gen = m_offerGeneration.fetch_add(1) + 1;
  {
    std::scoped_lock lock(m_pendingOfferMutex);
    m_pendingOffer.generation = gen;
    m_pendingOffer.offer = std::move(parsed);
    m_pendingOffer.optionalUtf8Text = optionalUtf8Text;
    m_hasPendingOffer = true;
  }

  HWND hwnd = nullptr;
  {
    std::scoped_lock lock(m_clipThreadMutex);
    hwnd = m_clipWindow;
  }
  if (hwnd == nullptr) {
    return false;
  }

  PostMessageW(hwnd, kMsgStageOffer, static_cast<WPARAM>(gen >> 32), static_cast<LPARAM>(gen & 0xFFFFFFFFULL));
  return true;
}

void MSWindowsFileTransferManager::cancelPendingLanOffer()
{
  m_offerGeneration.fetch_add(1);
  std::scoped_lock lock(m_pendingOfferMutex);
  m_hasPendingOffer = false;
  m_pendingOffer = PendingDelayedOffer{};
}

bool MSWindowsFileTransferManager::ensureClipWindowThreadRunning()
{
  std::scoped_lock lock(m_clipThreadMutex);
  if (m_clipWindow != nullptr && m_clipThread.joinable()) {
    return true;
  }
  if (m_clipThread.joinable()) {
    m_clipThread.join();
  }

  auto readyPromise = std::make_shared<std::promise<HWND>>();
  auto readyFuture = readyPromise->get_future();
  m_clipThread = std::thread([this, readyPromise]() { clipWindowThreadMain(readyPromise.get()); });
  if (readyFuture.wait_for(std::chrono::seconds(3)) == std::future_status::ready) {
    m_clipWindow = readyFuture.get();
  }
  return m_clipWindow != nullptr;
}

void MSWindowsFileTransferManager::clipWindowThreadMain(std::promise<HWND> *readyPromise)
{
  HINSTANCE hInst = GetModuleHandleW(nullptr);
  WNDCLASSEXW wc = {};
  wc.cbSize = sizeof(wc);
  wc.lpfnWndProc = &MSWindowsFileTransferManager::clipWindowProc;
  wc.hInstance = hInst;
  wc.lpszClassName = kClipWindowClassName;
  RegisterClassExW(&wc);

  HWND hwnd = CreateWindowExW(0, kClipWindowClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, hInst, this);
  if (readyPromise != nullptr) {
    readyPromise->set_value(hwnd);
  }
  if (hwnd == nullptr) {
    return;
  }

  MSG msg;
  while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }
}

LRESULT CALLBACK MSWindowsFileTransferManager::clipWindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
  if (msg == WM_NCCREATE) {
    const auto *cs = reinterpret_cast<const CREATESTRUCTW *>(lParam);
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
    return DefWindowProcW(hwnd, msg, wParam, lParam);
  }

  auto *self = reinterpret_cast<MSWindowsFileTransferManager *>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
  if (self == nullptr) {
    return DefWindowProcW(hwnd, msg, wParam, lParam);
  }

  switch (msg) {
  case kMsgStageOffer: {
    const uint64_t gen = (static_cast<uint64_t>(static_cast<uint32_t>(wParam)) << 32) |
                         static_cast<uint64_t>(static_cast<uint32_t>(lParam));
    self->handleStageOfferMessage(gen);
    return 0;
  }

  case WM_RENDERFORMAT:
    if (wParam == CF_HDROP) {
      self->handleRenderHDrop();
    }
    return 0;

  case WM_RENDERALLFORMATS:
    // Never trigger a potentially multi-GB LAN pull on process shutdown
    return 0;

  case WM_DESTROYCLIPBOARD: {
    std::scoped_lock lock(self->m_pendingOfferMutex);
    if (self->m_hasPendingOffer && self->m_pendingOffer.generation == self->m_offerGeneration.load()) {
      self->m_hasPendingOffer = false;
      self->m_pendingOffer = PendingDelayedOffer{};
    }
    return 0;
  }

  case kMsgQuitWindow:
    DestroyWindow(hwnd);
    return 0;

  case WM_DESTROY:
    PostQuitMessage(0);
    return 0;

  default:
    return DefWindowProcW(hwnd, msg, wParam, lParam);
  }
}

void MSWindowsFileTransferManager::handleStageOfferMessage(uint64_t generation)
{
  if (generation != m_offerGeneration.load()) {
    return;
  }

  std::string optionalText;
  {
    std::scoped_lock lock(m_pendingOfferMutex);
    if (!m_hasPendingOffer || m_pendingOffer.generation != generation) {
      return;
    }
    optionalText = m_pendingOffer.optionalUtf8Text;
  }

  bool opened = false;
  for (int i = 0; i < 5; ++i) {
    if (OpenClipboard(m_clipWindow)) {
      opened = true;
      break;
    }
    Sleep(5);
  }
  if (!opened) {
    LOG_WARN("file transfer: delayed clipboard window failed to open clipboard: %lu", GetLastError());
    return;
  }

  if (generation == m_offerGeneration.load() && EmptyClipboard()) {
    const UINT ownershipFmt = MSWindowsClipboard::getOwnershipFormat();
    HGLOBAL ownMem = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, 1);
    if (ownMem != nullptr && SetClipboardData(ownershipFmt, ownMem) == nullptr) {
      GlobalFree(ownMem);
    }

    HANDLE effectMem = createDropEffectHandle(1); // DROPEFFECT_COPY
    if (effectMem != nullptr && SetClipboardData(getPreferredDropEffectFormat(), effectMem) == nullptr) {
      GlobalFree(effectMem);
    }

    if (!optionalText.empty()) {
      const std::wstring wide = utf8ToWide(optionalText);
      if (!wide.empty()) {
        HANDLE textMem = createUtf16TextHandle(wide);
        if (textMem != nullptr && SetClipboardData(CF_UNICODETEXT, textMem) == nullptr) {
          GlobalFree(textMem);
        }
      }
    }

    // Delayed rendering: zero bytes pulled over LAN until user actually pastes (Ctrl+V)
    SetClipboardData(CF_HDROP, nullptr);
    LOG_INFO(
        "file transfer: staged delayed CF_HDROP on clipboard (gen=%llu)", static_cast<unsigned long long>(generation)
    );
  }

  CloseClipboard();
}

void MSWindowsFileTransferManager::handleRenderHDrop()
{
  PendingDelayedOffer snapshot;
  {
    std::scoped_lock lock(m_pendingOfferMutex);
    if (!m_hasPendingOffer || m_pendingOffer.generation != m_offerGeneration.load()) {
      return;
    }
    snapshot = m_pendingOffer;
  }

  LOG_INFO(
      "file transfer: paste requested, pulling %.2f MB over LAN TLS...",
      static_cast<double>(snapshot.offer.totalBytes) / (1024.0 * 1024.0)
  );

  const uint64_t expectedGen = snapshot.generation;
  const auto shouldCancel = [this, expectedGen]() {
    return m_serverStop.load() || m_offerGeneration.load() != expectedGen;
  };

  std::vector<std::wstring> topLevelPaths;
  if (!pullLanOfferInternal(snapshot.offer, topLevelPaths, shouldCancel) || topLevelPaths.empty()) {
    LOG_WARN("file transfer: delayed LAN pull failed or was cancelled");
    return;
  }

  HANDLE hDrop = createDropFilesHandle(topLevelPaths);
  if (hDrop != nullptr && SetClipboardData(CF_HDROP, hDrop) == nullptr) {
    GlobalFree(hDrop);
  }
}

std::filesystem::path MSWindowsFileTransferManager::resolveStagingRoot()
{
  std::filesystem::path root;
  bool needStartupCleanup = false;
  {
    std::scoped_lock lock(m_configMutex);
    if (!m_stagingRootOverride.empty()) {
      root = m_stagingRootOverride;
    }
    needStartupCleanup = !m_cleanedStartup;
    m_cleanedStartup = true;
  }

  if (root.empty()) {
    // Prefer %ProgramData%\Deskflow\FileTransfer so files written by the SYSTEM
    // service inherit BUILTIN\Users:(RX) and remain readable by non-elevated Explorer.
    wchar_t programDataEnv[MAX_PATH] = {};
    const DWORD envLen = GetEnvironmentVariableW(L"ProgramData", programDataEnv, MAX_PATH);
    const std::filesystem::path programDataBase = (envLen > 0 && envLen < MAX_PATH)
                                                      ? std::filesystem::path(programDataEnv)
                                                      : std::filesystem::path(L"C:\\ProgramData");
    const std::filesystem::path programDataDir = programDataBase / L"Deskflow" / L"FileTransfer";
    std::error_code ec;
    std::filesystem::create_directories(programDataDir, ec);
    if (!ec) {
      const std::filesystem::path probe = programDataDir / L".write_probe";
      HANDLE hProbe =
          CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN, nullptr);
      if (hProbe != INVALID_HANDLE_VALUE) {
        CloseHandle(hProbe);
        DeleteFileW(probe.c_str());
        root = programDataDir;
      }
    }

    if (root.empty()) {
      wchar_t tempPath[MAX_PATH] = {};
      const DWORD len = GetTempPathW(MAX_PATH, tempPath);
      if (len > 0 && len < MAX_PATH) {
        root = std::filesystem::path(tempPath) / L"DeskflowFileTransfer";
        std::filesystem::create_directories(root, ec);
      }
    }
  } else {
    std::error_code ec;
    std::filesystem::create_directories(root, ec);
  }

  if (!root.empty() && needStartupCleanup) {
    cleanupOldTransfers(root, true);
  }
  return root;
}

std::filesystem::path MSWindowsFileTransferManager::createTransferDirectory()
{
  const std::filesystem::path root = resolveStagingRoot();
  if (root.empty()) {
    return {};
  }

  cleanupOldTransfers(root, false);

  const uint64_t id = m_transferCounter.fetch_add(1) + 1;
  const auto nowTicks = std::chrono::steady_clock::now().time_since_epoch().count();
  const std::wstring dirName = L"tx_" + std::to_wstring(nowTicks) + L"_" + std::to_wstring(id);
  const std::filesystem::path transferDir = root / dirName;

  std::error_code ec;
  std::filesystem::create_directories(transferDir, ec);
  if (ec) {
    return {};
  }
  return transferDir;
}

void MSWindowsFileTransferManager::cleanupOldTransfers(const std::filesystem::path &root, bool removeAll)
{
  std::error_code ec;
  if (!std::filesystem::exists(root, ec)) {
    return;
  }

  struct DirInfo
  {
    std::filesystem::path path;
    std::filesystem::file_time_type mtime;
  };
  std::vector<DirInfo> dirs;

  for (const auto &entry : std::filesystem::directory_iterator(root, ec)) {
    std::error_code itemEc;
    if (!entry.is_directory(itemEc) || itemEc) {
      continue;
    }
    const auto mtime = entry.last_write_time(itemEc);
    if (!itemEc) {
      dirs.push_back(DirInfo{entry.path(), mtime});
    }
  }

  if (removeAll) {
    for (const auto &d : dirs) {
      std::error_code rmEc;
      std::filesystem::remove_all(d.path, rmEc);
    }
    return;
  }

  // Sort newest first; keep at most kMaxKeepTransferDirs recent directories and prune stale ones
  std::sort(dirs.begin(), dirs.end(), [](const DirInfo &a, const DirInfo &b) { return a.mtime > b.mtime; });
  const auto nowFileTime = std::filesystem::file_time_type::clock::now();

  for (size_t i = 0; i < dirs.size(); ++i) {
    const bool tooMany = i >= kMaxKeepTransferDirs;
    const bool tooOld = (nowFileTime - dirs[i].mtime) > kStaleTransferAge;
    if (tooMany || tooOld) {
      std::error_code rmEc;
      std::filesystem::remove_all(dirs[i].path, rmEc);
    }
  }
}

std::vector<std::string> MSWindowsFileTransferManager::collectLocalCandidateHosts() const
{
  struct Candidate
  {
    int priority = 100;
    std::string ip;
  };
  std::vector<Candidate> candidates;
  std::set<std::string> seen;

  bool includeLoopback = false;
  {
    std::scoped_lock lock(m_configMutex);
    includeLoopback = m_includeLoopbackForTests;
  }

  const auto interfaces = QNetworkInterface::allInterfaces();
  for (const auto &iface : interfaces) {
    const auto flags = iface.flags();
    if (!flags.testFlag(QNetworkInterface::IsUp) || !flags.testFlag(QNetworkInterface::IsRunning)) {
      continue;
    }
    if (flags.testFlag(QNetworkInterface::IsLoopBack)) {
      continue;
    }

    const auto type = iface.type();
    int ifaceBonus = 20;
    if (type == QNetworkInterface::Ethernet) {
      ifaceBonus = 0;
    } else if (type == QNetworkInterface::Wifi) {
      ifaceBonus = 5;
    }

    for (const auto &entry : iface.addressEntries()) {
      const QHostAddress addr = entry.ip();
      if (addr.protocol() != QAbstractSocket::IPv4Protocol) {
        continue;
      }
      const uint32_t ipv4 = addr.toIPv4Address();
      if (ipv4 == 0 || isLinkLocalIpv4(ipv4)) {
        continue;
      }
      const std::string ipStr = addr.toString().toStdString();
      if (!seen.insert(ipStr).second) {
        continue;
      }
      const int netClass = isRfc1918Ipv4(ipv4) ? 0 : 50;
      candidates.push_back(Candidate{netClass + ifaceBonus, ipStr});
    }
  }

  std::sort(candidates.begin(), candidates.end(), [](const Candidate &a, const Candidate &b) {
    return a.priority < b.priority;
  });

  std::vector<std::string> result;
  result.reserve(candidates.size() + (includeLoopback ? 1 : 0));
  if (includeLoopback) {
    result.push_back("127.0.0.1");
  }
  for (const auto &c : candidates) {
    result.push_back(c.ip);
  }
  return result;
}

std::vector<std::string>
MSWindowsFileTransferManager::prioritizeCandidateHosts(const std::vector<std::string> &hosts) const
{
  struct LocalSubnet
  {
    uint32_t ip = 0;
    uint32_t mask = 0;
  };
  std::vector<LocalSubnet> localSubnets;

  for (const auto &iface : QNetworkInterface::allInterfaces()) {
    const auto flags = iface.flags();
    if (!flags.testFlag(QNetworkInterface::IsUp) || !flags.testFlag(QNetworkInterface::IsRunning) ||
        flags.testFlag(QNetworkInterface::IsLoopBack)) {
      continue;
    }
    for (const auto &entry : iface.addressEntries()) {
      if (entry.ip().protocol() != QAbstractSocket::IPv4Protocol) {
        continue;
      }
      localSubnets.push_back(LocalSubnet{entry.ip().toIPv4Address(), entry.netmask().toIPv4Address()});
    }
  }

  struct RankedHost
  {
    int rank = 100;
    size_t originalIndex = 0;
    std::string ip;
  };
  std::vector<RankedHost> ranked;
  ranked.reserve(hosts.size());

  for (size_t i = 0; i < hosts.size(); ++i) {
    const QHostAddress addr(QString::fromStdString(hosts[i]));
    int rank = 50;
    if (addr.protocol() == QAbstractSocket::IPv4Protocol) {
      const uint32_t ipv4 = addr.toIPv4Address();
      if (hosts[i] == "127.0.0.1") {
        rank = 0;
      } else {
        bool sameSubnet = false;
        for (const auto &s : localSubnets) {
          if (s.mask != 0 && (ipv4 & s.mask) == (s.ip & s.mask)) {
            sameSubnet = true;
            break;
          }
        }
        if (sameSubnet) {
          rank = 10;
        } else if (isRfc1918Ipv4(ipv4)) {
          rank = 20;
        }
      }
    }
    ranked.push_back(RankedHost{rank, i, hosts[i]});
  }

  std::stable_sort(ranked.begin(), ranked.end(), [](const RankedHost &a, const RankedHost &b) {
    if (a.rank != b.rank) {
      return a.rank < b.rank;
    }
    return a.originalIndex < b.originalIndex;
  });

  std::vector<std::string> out;
  out.reserve(ranked.size());
  for (const auto &r : ranked) {
    out.push_back(r.ip);
  }
  return out;
}
