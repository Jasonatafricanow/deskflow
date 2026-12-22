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

#include <Wtsapi32.h>
#include <aclapi.h>
#include <sddl.h>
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
#include <cwchar>
#include <cwctype>
#include <limits>
#include <memory>
#include <set>
#include <sstream>
#include <unordered_map>

namespace {

constexpr char kDfilMagic[4] = {'D', 'F', 'I', 'L'};
constexpr char kDfstMagic[4] = {'D', 'F', 'S', 'T'};
constexpr uint8_t kWireVersion = 1;
constexpr uint8_t kModeInline = 1;
constexpr uint8_t kModeLanRef = 2;

constexpr UINT kMsgStageOffer = WM_APP + 1;
constexpr UINT kMsgQuitWindow = WM_APP + 2;
constexpr wchar_t kClipWindowClassName[] = L"DeskflowDelayedFileClipWindow";

constexpr auto kOfferTtl = std::chrono::minutes(30);
constexpr int kMaxConcurrentWorkers = 4;
constexpr int kMaxConcurrentConnectionsPerIp = 2;
constexpr auto kAuthDeadline = std::chrono::seconds(5);
constexpr int kConnectTimeoutMs = 2000;
constexpr int kSocketIoTimeoutMs = 15000;
constexpr int kSocketBufferBytes = 1024 * 1024;
constexpr int kMaxPathRecursionDepth = 128;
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

bool isUnicodeWhitespace(wchar_t ch)
{
  if (std::iswspace(ch) != 0) {
    return true;
  }
  switch (ch) {
  case 0x0085: // NEXT LINE
  case 0x00A0: // NO-BREAK SPACE
  case 0x1680: // OGHAM SPACE MARK
  case 0x2000: // EN QUAD .. HAIR SPACE
  case 0x2001:
  case 0x2002:
  case 0x2003:
  case 0x2004:
  case 0x2005:
  case 0x2006:
  case 0x2007:
  case 0x2008:
  case 0x2009:
  case 0x200A:
  case 0x2028: // LINE SEPARATOR
  case 0x2029: // PARAGRAPH SEPARATOR
  case 0x202F: // NARROW NO-BREAK SPACE
  case 0x205F: // MEDIUM MATHEMATICAL SPACE
  case 0x3000: // IDEOGRAPHIC SPACE
    return true;
  default:
    return false;
  }
}

bool isReservedWindowsName(const std::wstring &component)
{
  std::wstring stem = component;
  const size_t dot = stem.find(L'.');
  if (dot != std::wstring::npos) {
    stem.resize(dot);
  }
  while (!stem.empty() && isUnicodeWhitespace(stem.back())) {
    stem.pop_back();
  }
  if (stem.empty()) {
    return false;
  }

  std::wstring upper;
  upper.reserve(stem.size());
  for (wchar_t ch : stem) {
    if (ch >= L'a' && ch <= L'z') {
      upper.push_back(static_cast<wchar_t>(ch - L'a' + L'A'));
    } else {
      upper.push_back(ch);
    }
  }

  if (upper == L"CON" || upper == L"PRN" || upper == L"AUX" || upper == L"NUL" || upper == L"CONIN$" ||
      upper == L"CONOUT$") {
    return true;
  }
  if (upper.size() == 4 && (upper.rfind(L"COM", 0) == 0 || upper.rfind(L"LPT", 0) == 0)) {
    const wchar_t d = upper[3];
    return (d >= L'0' && d <= L'9') || d == 0x00B9 || d == 0x00B2 || d == 0x00B3;
  }
  return false;
}

std::wstring bytesToHexWide(const uint8_t *data, size_t len)
{
  static constexpr wchar_t kHexDigits[] = L"0123456789abcdef";
  std::wstring out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(kHexDigits[(data[i] >> 4) & 0x0F]);
    out.push_back(kHexDigits[data[i] & 0x0F]);
  }
  return out;
}

std::filesystem::path normalizeWindowsPath(const std::filesystem::path &path)
{
  std::filesystem::path norm = path.lexically_normal().make_preferred();
  while (!norm.empty() && norm != norm.root_path() && norm.filename().empty()) {
    norm = norm.parent_path();
  }
  return norm;
}

struct ProcessSecurityContext
{
  bool isElevated = false;
  bool isSystem = false;
  std::vector<BYTE> processUserSidBuf;
  std::wstring processUserSidStr;

  PSID processUserSid() const
  {
    return processUserSidBuf.empty() ? nullptr : const_cast<BYTE *>(processUserSidBuf.data());
  }
};

bool isValidSidString(const std::wstring &sid)
{
  if (sid.size() < 4 || sid[0] != L'S' || sid[1] != L'-') {
    return false;
  }
  for (size_t i = 2; i < sid.size(); ++i) {
    const wchar_t ch = sid[i];
    if (!((ch >= L'0' && ch <= L'9') || ch == L'-')) {
      return false;
    }
  }
  return true;
}

bool queryProcessSecurityContext(ProcessSecurityContext &outCtx)
{
  outCtx = ProcessSecurityContext{};
  HANDLE hToken = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
    return false;
  }

  DWORD needed = 0;
  GetTokenInformation(hToken, TokenUser, nullptr, 0, &needed);
  if (needed == 0) {
    CloseHandle(hToken);
    return false;
  }

  std::vector<BYTE> tokenUserBuf(needed);
  if (!GetTokenInformation(hToken, TokenUser, tokenUserBuf.data(), needed, &needed)) {
    CloseHandle(hToken);
    return false;
  }

  const auto *tokenUser = reinterpret_cast<const TOKEN_USER *>(tokenUserBuf.data());
  if (tokenUser->User.Sid == nullptr) {
    CloseHandle(hToken);
    return false;
  }

  const DWORD sidLen = GetLengthSid(tokenUser->User.Sid);
  outCtx.processUserSidBuf.resize(sidLen);
  if (!CopySid(sidLen, outCtx.processUserSidBuf.data(), tokenUser->User.Sid)) {
    CloseHandle(hToken);
    return false;
  }

  outCtx.isSystem = (IsWellKnownSid(outCtx.processUserSid(), WinLocalSystemSid) != FALSE);

  LPWSTR sidStr = nullptr;
  if (ConvertSidToStringSidW(outCtx.processUserSid(), &sidStr) && sidStr != nullptr) {
    outCtx.processUserSidStr = sidStr;
    LocalFree(sidStr);
  }

  TOKEN_ELEVATION elevation = {};
  DWORD elevSize = sizeof(elevation);
  if (GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &elevSize)) {
    outCtx.isElevated = (elevation.TokenIsElevated != 0);
  }
  if (outCtx.isSystem) {
    outCtx.isElevated = true;
  }

  CloseHandle(hToken);
  return !outCtx.processUserSidBuf.empty() && isValidSidString(outCtx.processUserSidStr);
}

bool queryActiveConsoleUserSid(DWORD &outSessionId, std::wstring &outSidStr)
{
  outSidStr.clear();
  outSessionId = WTSGetActiveConsoleSessionId();
  if (outSessionId == 0xFFFFFFFFu) {
    return false;
  }

  HANDLE userToken = nullptr;
  if (!WTSQueryUserToken(outSessionId, &userToken)) {
    return false;
  }

  DWORD needed = 0;
  GetTokenInformation(userToken, TokenUser, nullptr, 0, &needed);
  if (needed > 0) {
    std::vector<BYTE> tokenUserBuf(needed);
    if (GetTokenInformation(userToken, TokenUser, tokenUserBuf.data(), needed, &needed)) {
      const auto *tokenUser = reinterpret_cast<const TOKEN_USER *>(tokenUserBuf.data());
      if (tokenUser->User.Sid != nullptr) {
        LPWSTR sidStr = nullptr;
        if (ConvertSidToStringSidW(tokenUser->User.Sid, &sidStr) && sidStr != nullptr) {
          if (isValidSidString(sidStr)) {
            outSidStr = sidStr;
          }
          LocalFree(sidStr);
        }
      }
    }
  }

  CloseHandle(userToken);
  return !outSidStr.empty();
}

std::wstring buildRestrictiveSddl(bool isElevated, const std::wstring &allowedUserSidStr, bool traverseOnly)
{
  std::wstring sddl = traverseOnly ? L"D:P(A;;FA;;;SY)(A;;FA;;;BA)" : L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
  if (isValidSidString(allowedUserSidStr) && allowedUserSidStr != L"S-1-5-18" &&
      allowedUserSidStr != L"S-1-5-32-544") {
    if (traverseOnly) {
      sddl += L"(A;;FX;;;" + allowedUserSidStr + L")";
    } else if (isElevated) {
      // Grant read/execute to active interactive console user so Explorer can copy staged files
      // without allowing unprivileged user processes to modify or plant junctions in SYSTEM staging.
      sddl += L"(A;OICI;FRFX;;;" + allowedUserSidStr + L")";
    } else {
      sddl += L"(A;OICI;FA;;;" + allowedUserSidStr + L")";
    }
  }
  return sddl;
}

bool hasReparsePointInPath(const std::filesystem::path &rawPath)
{
  const std::filesystem::path normPath = normalizeWindowsPath(rawPath);
  if (normPath.empty()) {
    return true;
  }
  std::filesystem::path current;
  for (const auto &part : normPath) {
    if (part.empty() || part == L".") {
      continue;
    }
    current /= part;
    if (current == normPath.root_name() || current == normPath.root_path()) {
      continue;
    }
    const DWORD attrs = GetFileAttributesW(current.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
      const DWORD err = GetLastError();
      if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
        continue;
      }
      return true;
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      return true;
    }
  }
  return false;
}

bool hasReparsePointBetween(const std::filesystem::path &rawBase, const std::filesystem::path &rawTarget)
{
  const std::filesystem::path base = normalizeWindowsPath(rawBase);
  const std::filesystem::path target = normalizeWindowsPath(rawTarget);
  if (base.empty() || target.empty()) {
    return true;
  }

  const DWORD baseAttrs = GetFileAttributesW(base.c_str());
  if (baseAttrs == INVALID_FILE_ATTRIBUTES || (baseAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return true;
  }

  const std::filesystem::path rel = target.lexically_relative(base);
  if (rel.empty()) {
    return true;
  }

  std::filesystem::path current = base;
  for (const auto &part : rel) {
    if (part.empty() || part == L".") {
      continue;
    }
    if (part == L"..") {
      return true;
    }
    current /= part;
    const DWORD attrs = GetFileAttributesW(current.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      return true;
    }
  }
  return false;
}

bool isTrustedOwnerSid(PSID ownerSid, const ProcessSecurityContext &secCtx)
{
  if (ownerSid == nullptr) {
    return false;
  }
  if (IsWellKnownSid(ownerSid, WinLocalSystemSid) != FALSE ||
      IsWellKnownSid(ownerSid, WinBuiltinAdministratorsSid) != FALSE) {
    return true;
  }
  if (!secCtx.isElevated && secCtx.processUserSid() != nullptr &&
      EqualSid(ownerSid, secCtx.processUserSid()) != FALSE) {
    return true;
  }
  return false;
}

bool verifyDirectoryOwnerAndNotReparse(const std::filesystem::path &dir, const ProcessSecurityContext &secCtx)
{
  HANDLE hDir = CreateFileW(
      dir.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr
  );
  if (hDir == INVALID_HANDLE_VALUE) {
    return false;
  }

  BY_HANDLE_FILE_INFORMATION bhfi = {};
  if (!GetFileInformationByHandle(hDir, &bhfi) || (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    CloseHandle(hDir);
    return false;
  }

  PSID ownerSid = nullptr;
  PSECURITY_DESCRIPTOR ownerSd = nullptr;
  const DWORD rc = GetSecurityInfo(
      hDir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &ownerSid, nullptr, nullptr, nullptr, &ownerSd
  );
  CloseHandle(hDir);
  if (rc != ERROR_SUCCESS || ownerSid == nullptr) {
    if (ownerSd != nullptr) {
      LocalFree(ownerSd);
    }
    return false;
  }

  const bool trusted = isTrustedOwnerSid(ownerSid, secCtx);
  LocalFree(ownerSd);
  return trusted;
}

bool ensureParentDirectoriesNoReparse(const std::filesystem::path &rawParentDir)
{
  const std::filesystem::path parentDir = normalizeWindowsPath(rawParentDir);
  if (parentDir.empty()) {
    return false;
  }
  std::filesystem::path current;
  for (const auto &part : parentDir) {
    if (part.empty() || part == L".") {
      continue;
    }
    current /= part;
    if (current == parentDir.root_name() || current == parentDir.root_path()) {
      continue;
    }
    DWORD attrs = GetFileAttributesW(current.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
      const DWORD err = GetLastError();
      if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
        return false;
      }
      if (!CreateDirectoryW(current.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
      }
      attrs = GetFileAttributesW(current.c_str());
    }
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      return false;
    }
  }
  return true;
}

bool ensureSecureDirectory(
    const std::filesystem::path &rawDir, const std::wstring &sddl, const ProcessSecurityContext &secCtx
)
{
  const std::filesystem::path dir = normalizeWindowsPath(rawDir);
  if (dir.empty() || hasReparsePointInPath(dir)) {
    return false;
  }
  if (!ensureParentDirectoriesNoReparse(dir.parent_path())) {
    return false;
  }

  PSECURITY_DESCRIPTOR sd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) ||
      sd == nullptr) {
    return false;
  }

  BOOL daclPresent = FALSE;
  PACL dacl = nullptr;
  BOOL daclDefaulted = FALSE;
  if (!GetSecurityDescriptorDacl(sd, &daclPresent, &dacl, &daclDefaulted) || !daclPresent || dacl == nullptr) {
    LocalFree(sd);
    return false;
  }

  SECURITY_ATTRIBUTES sa = {};
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = sd;
  sa.bInheritHandle = FALSE;

  if (!CreateDirectoryW(dir.c_str(), &sa) && GetLastError() != ERROR_ALREADY_EXISTS) {
    LocalFree(sd);
    return false;
  }

  HANDLE hDir = CreateFileW(
      dir.c_str(), READ_CONTROL | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr
  );
  if (hDir == INVALID_HANDLE_VALUE) {
    LocalFree(sd);
    return false;
  }

  BY_HANDLE_FILE_INFORMATION bhfi = {};
  if (!GetFileInformationByHandle(hDir, &bhfi) || (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    CloseHandle(hDir);
    LocalFree(sd);
    return false;
  }

  PSID ownerSid = nullptr;
  PSECURITY_DESCRIPTOR ownerSd = nullptr;
  const DWORD getRc = GetSecurityInfo(
      hDir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &ownerSid, nullptr, nullptr, nullptr, &ownerSd
  );
  if (getRc != ERROR_SUCCESS || ownerSid == nullptr) {
    if (ownerSd != nullptr) {
      LocalFree(ownerSd);
    }
    CloseHandle(hDir);
    LocalFree(sd);
    return false;
  }

  const bool ownerOk = isTrustedOwnerSid(ownerSid, secCtx);
  LocalFree(ownerSd);
  if (!ownerOk) {
    LOG_WARN("file transfer: untrusted owner on staging directory");
    CloseHandle(hDir);
    LocalFree(sd);
    return false;
  }

  const DWORD setRc = SetSecurityInfo(
      hDir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl,
      nullptr
  );
  CloseHandle(hDir);
  LocalFree(sd);

  return setRc == ERROR_SUCCESS && !hasReparsePointInPath(dir);
}

bool verifyDirectoryWritable(const std::filesystem::path &dir)
{
  std::array<uint8_t, 16> rnd = {};
  if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
    return false;
  }
  const std::filesystem::path probe = dir / (L".write_probe_" + bytesToHexWide(rnd.data(), rnd.size()));
  HANDLE hProbe = CreateFileW(
      probe.c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
      FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE,
      nullptr
  );
  if (hProbe == INVALID_HANDLE_VALUE) {
    return false;
  }
  CloseHandle(hProbe);
  return true;
}

bool createSubdirectoriesSafely(const std::filesystem::path &baseDir, const std::filesystem::path &safeRelativeDir)
{
  const DWORD baseAttrs = GetFileAttributesW(baseDir.c_str());
  if (baseAttrs == INVALID_FILE_ATTRIBUTES || (baseAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (baseAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return false;
  }

  std::filesystem::path current = baseDir;
  for (const auto &part : safeRelativeDir) {
    if (part.empty() || part == L".") {
      continue;
    }
    if (part == L"..") {
      return false;
    }
    current /= part;
    DWORD attrs = GetFileAttributesW(current.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
      if (!CreateDirectoryW(current.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
      }
      attrs = GetFileAttributesW(current.c_str());
    }
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      return false;
    }
  }
  return true;
}

void removePathSafely(const std::filesystem::path &target, int depth = 0)
{
  if (depth > kMaxPathRecursionDepth || target.empty()) {
    return;
  }
  const DWORD attrs = GetFileAttributesW(target.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    return;
  }

  // Never traverse reparse points (NTFS junctions / symlinks): unlink the reparse point itself.
  if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      RemoveDirectoryW(target.c_str());
    } else {
      DeleteFileW(target.c_str());
    }
    return;
  }

  if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
    if ((attrs & FILE_ATTRIBUTE_READONLY) != 0) {
      SetFileAttributesW(target.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    DeleteFileW(target.c_str());
    return;
  }

  const std::wstring pattern = (target / L"*").wstring();
  WIN32_FIND_DATAW ffd = {};
  HANDLE hFind = FindFirstFileW(pattern.c_str(), &ffd);
  if (hFind != INVALID_HANDLE_VALUE) {
    do {
      if (std::wcscmp(ffd.cFileName, L".") == 0 || std::wcscmp(ffd.cFileName, L"..") == 0) {
        continue;
      }
      const std::filesystem::path child = target / ffd.cFileName;
      if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
          RemoveDirectoryW(child.c_str());
        } else {
          DeleteFileW(child.c_str());
        }
      } else if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        removePathSafely(child, depth + 1);
      } else {
        const DWORD childAttrs = GetFileAttributesW(child.c_str());
        if (childAttrs != INVALID_FILE_ATTRIBUTES && (childAttrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
            (childAttrs & FILE_ATTRIBUTE_READONLY) != 0) {
          SetFileAttributesW(child.c_str(), childAttrs & ~FILE_ATTRIBUTE_READONLY);
        }
        DeleteFileW(child.c_str());
      }
    } while (FindNextFileW(hFind, &ffd));
    FindClose(hFind);
  }

  if ((attrs & FILE_ATTRIBUTE_READONLY) != 0) {
    SetFileAttributesW(target.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
  }
  RemoveDirectoryW(target.c_str());
}

bool hasSufficientDiskSpace(const std::filesystem::path &dir, uint64_t requiredBytes)
{
  ULARGE_INTEGER freeBytesAvailable = {};
  if (!GetDiskFreeSpaceExW(dir.c_str(), &freeBytesAvailable, nullptr, nullptr)) {
    LOG_WARN("file transfer: GetDiskFreeSpaceExW failed (err=%lu)", GetLastError());
    return false;
  }
  const uint64_t freeBytes = freeBytesAvailable.QuadPart;
  if (freeBytes <= MSWindowsFileTransferManager::kMinFreeDiskReserveBytes) {
    return false;
  }
  const uint64_t usableBytes = freeBytes - MSWindowsFileTransferManager::kMinFreeDiskReserveBytes;
  return requiredBytes <= usableBytes;
}

HANDLE openRegularSourceFileNoReparse(const std::wstring &path, const std::wstring &sourceRoot)
{
  const DWORD attrs = GetFileAttributesW(path.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
      (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    return INVALID_HANDLE_VALUE;
  }
  if (!sourceRoot.empty() && hasReparsePointBetween(sourceRoot, path)) {
    return INVALID_HANDLE_VALUE;
  }

  HANDLE hFile = CreateFileW(
      path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr
  );
  if (hFile == INVALID_HANDLE_VALUE) {
    return INVALID_HANDLE_VALUE;
  }

  BY_HANDLE_FILE_INFORMATION bhfi = {};
  if (!GetFileInformationByHandle(hFile, &bhfi) || (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
      (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    CloseHandle(hFile);
    return INVALID_HANDLE_VALUE;
  }
  return hFile;
}

bool waitForSocketReady(
    SOCKET sock, bool waitRead, bool waitWrite, std::chrono::steady_clock::time_point deadline,
    const std::function<bool()> &shouldCancel
)
{
  while (true) {
    if (shouldCancel && shouldCancel()) {
      return false;
    }
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      return false;
    }
    const int64_t remainingMs = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    const long sliceMs = static_cast<long>(std::min<int64_t>(std::max<int64_t>(remainingMs, 1), 250));

    fd_set readSet;
    fd_set writeSet;
    fd_set exceptSet;
    FD_ZERO(&readSet);
    FD_ZERO(&writeSet);
    FD_ZERO(&exceptSet);
    if (waitRead) {
      FD_SET(sock, &readSet);
    }
    if (waitWrite) {
      FD_SET(sock, &writeSet);
    }
    FD_SET(sock, &exceptSet);

    timeval tv = {};
    tv.tv_sec = sliceMs / 1000;
    tv.tv_usec = (sliceMs % 1000) * 1000;

    const int sel = select(0, waitRead ? &readSet : nullptr, waitWrite ? &writeSet : nullptr, &exceptSet, &tv);
    if (sel < 0) {
      return false;
    }
    if (sel == 0) {
      continue;
    }
    if (FD_ISSET(sock, &exceptSet)) {
      return false;
    }
    if ((waitRead && FD_ISSET(sock, &readSet)) || (waitWrite && FD_ISSET(sock, &writeSet))) {
      return true;
    }
  }
}

bool sslAcceptWithDeadline(
    SSL *ssl, SOCKET sock, std::chrono::steady_clock::time_point deadline, const std::function<bool()> &shouldCancel
)
{
  while (true) {
    if (shouldCancel && shouldCancel()) {
      return false;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      return false;
    }
    const int rc = SSL_accept(ssl);
    if (rc == 1) {
      return true;
    }
    const int err = SSL_get_error(ssl, rc);
    if (err == SSL_ERROR_WANT_READ) {
      if (!waitForSocketReady(sock, true, false, deadline, shouldCancel)) {
        return false;
      }
    } else if (err == SSL_ERROR_WANT_WRITE) {
      if (!waitForSocketReady(sock, false, true, deadline, shouldCancel)) {
        return false;
      }
    } else {
      return false;
    }
  }
}

bool sslReadExactWithDeadline(
    SSL *ssl, SOCKET sock, void *data, size_t len, std::chrono::steady_clock::time_point deadline,
    const std::function<bool()> &shouldCancel
)
{
  auto *ptr = static_cast<char *>(data);
  size_t remaining = len;
  while (remaining > 0) {
    if (shouldCancel && shouldCancel()) {
      return false;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      return false;
    }
    const int toRead = static_cast<int>(std::min<size_t>(remaining, MSWindowsFileTransferManager::kStreamChunkBytes));
    const int n = SSL_read(ssl, ptr, toRead);
    if (n > 0) {
      ptr += n;
      remaining -= static_cast<size_t>(n);
      continue;
    }
    const int err = SSL_get_error(ssl, n);
    if (err == SSL_ERROR_WANT_READ) {
      if (!waitForSocketReady(sock, true, false, deadline, shouldCancel)) {
        return false;
      }
    } else if (err == SSL_ERROR_WANT_WRITE) {
      if (!waitForSocketReady(sock, false, true, deadline, shouldCancel)) {
        return false;
      }
    } else {
      return false;
    }
  }
  return true;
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

  SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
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

bool readFileIntoString(
    const std::wstring &path, const std::wstring &sourceRoot, uint64_t expectedSize, std::string &dst
)
{
  HANDLE hFile = openRegularSourceFileNoReparse(path, sourceRoot);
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

  // Stop ephemeral LAN TLS server and join all worker threads before freeing SSL_CTX / WSACleanup
  stopTlsServer();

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

void MSWindowsFileTransferManager::setMaxLanTransferBytesForTests(uint64_t maxBytes)
{
  std::scoped_lock lock(m_configMutex);
  m_maxLanTransferBytesOverride = maxBytes;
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

uint64_t MSWindowsFileTransferManager::effectiveMaxLanTransferBytes() const
{
  std::scoped_lock lock(m_configMutex);
  if (m_maxLanTransferBytesOverride > 0) {
    return m_maxLanTransferBytesOverride;
  }
  return kMaxLanTransferBytes;
}

void MSWindowsFileTransferManager::clearOutgoingOffers()
{
  bool hadOffers = false;
  {
    std::scoped_lock lock(m_offersMutex);
    hadOffers = !m_outgoingOffers.empty();
    m_outgoingOffers.clear();
  }
  if (hadOffers || isTlsServerRunning()) {
    stopTlsServer();
  }
}

bool MSWindowsFileTransferManager::hasActiveOutgoingOffers() const
{
  std::scoped_lock lock(m_offersMutex);
  const auto now = std::chrono::steady_clock::now();
  for (const auto &offer : m_outgoingOffers) {
    if ((now - offer.createdAt) <= kOfferTtl) {
      return true;
    }
  }
  return false;
}

bool MSWindowsFileTransferManager::isTlsServerRunning() const
{
  std::scoped_lock lock(m_serverMutex);
  return m_listenSocket != static_cast<uintptr_t>(INVALID_SOCKET) && m_serverPort != 0 && m_sslServerCtx != nullptr &&
         !m_serverStop.load();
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
    if (isUnicodeWhitespace(part.back()) || part.back() == L'.') {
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
  return publishOutgoingFiles(paths);
}

std::string MSWindowsFileTransferManager::publishOutgoingFiles(const std::vector<std::wstring> &paths)
{
  if (paths.empty()) {
    clearOutgoingOffers();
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

    const std::filesystem::path fsPath = normalizeWindowsPath(rawPath);
    const std::wstring normDiskPath = fsPath.wstring();
    const DWORD attrs = GetFileAttributesW(normDiskPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      continue;
    }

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
      if (ec || fsize > (std::numeric_limits<uint64_t>::max() - totalBytes)) {
        continue;
      }
      topLevelNames.push_back(topUtf8);
      entries.push_back(StagedEntry{false, topUtf8, normDiskPath, normDiskPath, fsize});
      totalBytes += fsize;
    } else {
      topLevelNames.push_back(topUtf8);
      entries.push_back(StagedEntry{true, topUtf8, normDiskPath, normDiskPath, 0});

      struct DirWalkItem
      {
        std::wstring diskPath;
        std::string relUtf8;
        int depth = 0;
      };
      std::vector<DirWalkItem> stack;
      stack.push_back(DirWalkItem{normDiskPath, topUtf8, 0});

      while (!stack.empty() && entries.size() < kMaxEntryCount) {
        const DirWalkItem dirItem = std::move(stack.back());
        stack.pop_back();
        if (dirItem.depth >= kMaxPathRecursionDepth) {
          continue;
        }

        const std::wstring searchPattern = (std::filesystem::path(dirItem.diskPath) / L"*").wstring();
        WIN32_FIND_DATAW ffd = {};
        HANDLE hFind = FindFirstFileW(searchPattern.c_str(), &ffd);
        if (hFind == INVALID_HANDLE_VALUE) {
          continue;
        }

        do {
          if (std::wcscmp(ffd.cFileName, L".") == 0 || std::wcscmp(ffd.cFileName, L"..") == 0) {
            continue;
          }
          if (entries.size() >= kMaxEntryCount) {
            LOG_WARN("file transfer: reached max entry count (%u) inside folder", kMaxEntryCount);
            break;
          }

          const std::wstring childDiskPath = dirItem.diskPath + L"\\" + ffd.cFileName;
          const DWORD childAttrs = GetFileAttributesW(childDiskPath.c_str());
          if (childAttrs == INVALID_FILE_ATTRIBUTES || (childAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
              (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            continue;
          }

          const std::string childNameUtf8 = wideToUtf8(ffd.cFileName);
          if (childNameUtf8.empty()) {
            continue;
          }
          std::string relUtf8 = dirItem.relUtf8 + "/" + childNameUtf8;
          std::wstring checkSafe;
          if (!sanitizeRelativePath(relUtf8, checkSafe)) {
            continue;
          }

          if ((childAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            entries.push_back(StagedEntry{true, relUtf8, childDiskPath, normDiskPath, 0});
            stack.push_back(DirWalkItem{childDiskPath, std::move(relUtf8), dirItem.depth + 1});
          } else {
            ULARGE_INTEGER sz = {};
            sz.LowPart = ffd.nFileSizeLow;
            sz.HighPart = ffd.nFileSizeHigh;
            const uint64_t fsize = sz.QuadPart;
            if (fsize <= (std::numeric_limits<uint64_t>::max() - totalBytes)) {
              entries.push_back(StagedEntry{false, std::move(relUtf8), childDiskPath, normDiskPath, fsize});
              totalBytes += fsize;
            }
          }
        } while (FindNextFileW(hFind, &ffd));

        FindClose(hFind);
      }
    }
  }

  if (entries.empty() || topLevelNames.empty()) {
    clearOutgoingOffers();
    return {};
  }

  // Estimate inline payload size to decide Inline (<= 50 MiB) vs LAN TLS (> 50 MiB)
  const uint64_t threshold = effectiveInlineThresholdBytes();
  uint64_t estimatedInlineSize = 8 + 4 + 4;
  bool inlineSizeOverflow = false;
  for (const auto &name : topLevelNames) {
    const uint64_t add = 4ULL + static_cast<uint64_t>(name.size());
    if (add > std::numeric_limits<uint64_t>::max() - estimatedInlineSize) {
      inlineSizeOverflow = true;
      break;
    }
    estimatedInlineSize += add;
  }
  if (!inlineSizeOverflow) {
    for (const auto &e : entries) {
      const uint64_t metaAdd = 1ULL + 4ULL + static_cast<uint64_t>(e.relPathUtf8.size()) + 8ULL;
      if (metaAdd > std::numeric_limits<uint64_t>::max() - estimatedInlineSize ||
          e.fileSize > std::numeric_limits<uint64_t>::max() - (estimatedInlineSize + metaAdd)) {
        inlineSizeOverflow = true;
        break;
      }
      estimatedInlineSize += metaAdd + e.fileSize;
    }
  }

  if (!inlineSizeOverflow && totalBytes <= threshold && estimatedInlineSize <= kMaxInlinePayloadBytes) {
    // New inline clipboard file publish supersedes any prior outgoing LAN offers
    clearOutgoingOffers();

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
        if (!readFileIntoString(e.sourcePath, e.sourceRoot, e.fileSize, payload)) {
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
  const auto hosts = collectLocalCandidateHosts();
  if (hosts.empty()) {
    LOG_WARN("file transfer: no active LAN IPv4 addresses available");
    clearOutgoingOffers();
    return {};
  }

  OutgoingOffer offer;
  if (RAND_bytes(offer.token.data(), static_cast<int>(offer.token.size())) != 1) {
    LOG_WARN("file transfer: RAND_bytes failed");
    clearOutgoingOffers();
    return {};
  }
  offer.topLevelNames = topLevelNames;
  offer.entries = std::move(entries);
  offer.totalBytes = totalBytes;
  offer.createdAt = std::chrono::steady_clock::now();

  const std::array<uint8_t, 32> tokenCopy = offer.token;
  {
    std::scoped_lock lock(m_offersMutex);
    // Revoke all prior outgoing LAN offers when publishing new clipboard files
    m_outgoingOffers.clear();
    m_outgoingOffers.push_back(std::move(offer));
  }

  uint16_t port = 0;
  std::array<uint8_t, 32> certSha256 = {};
  if (!ensureTlsServerRunning(port, certSha256)) {
    LOG_WARN("file transfer: failed to start LAN TLS server");
    clearOutgoingOffers();
    return {};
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
      removePathSafely(transferDir);
      return false;
    }

    const std::filesystem::path safeRelPath(safeRel);
    const std::filesystem::path targetPath = transferDir / safeRelPath;
    if (isDir != 0) {
      if (dataLen != 0 || !createSubdirectoriesSafely(transferDir, safeRelPath)) {
        removePathSafely(transferDir);
        return false;
      }
    } else {
      if (static_cast<uint64_t>(end - ptr) < dataLen) {
        removePathSafely(transferDir);
        return false;
      }
      if (!createSubdirectoriesSafely(transferDir, safeRelPath.parent_path())) {
        removePathSafely(transferDir);
        return false;
      }
      HANDLE hFile = CreateFileW(
          targetPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr
      );
      if (hFile == INVALID_HANDLE_VALUE) {
        removePathSafely(transferDir);
        return false;
      }
      const bool ok = (dataLen == 0) || writeAllToFile(hFile, ptr, static_cast<size_t>(dataLen));
      CloseHandle(hFile);
      if (!ok) {
        removePathSafely(transferDir);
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
  if (!readU64(ptr, end, outOffer.totalBytes) || outOffer.totalBytes > kMaxLanTransferBytes) {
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
  m_cancelPull.store(false);
  return true;
}

bool MSWindowsFileTransferManager::ensureTlsServerRunning(uint16_t &outPort, std::array<uint8_t, 32> &outCertSha256)
{
  if (!ensureWinsockInitialized()) {
    return false;
  }

  std::scoped_lock lifecycleLock(m_serverLifecycleMutex);
  {
    std::scoped_lock lock(m_serverMutex);
    if (m_listenSocket != static_cast<uintptr_t>(INVALID_SOCKET) && m_serverPort != 0 && m_sslServerCtx != nullptr &&
        !m_serverStop.load()) {
      outPort = m_serverPort;
      outCertSha256 = m_serverCertSha256;
      return true;
    }
  }

  // Clean up any previously stopped server thread/workers/context before starting a fresh listener
  stopTlsServerLocked();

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

  const int exclusive = 1;
  const int exRc =
      setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char *>(&exclusive), sizeof(exclusive));
  if (exRc == SOCKET_ERROR) {
    LOG_WARN("file transfer: failed to set SO_EXCLUSIVEADDRUSE (err=%d)", WSAGetLastError());
    closesocket(sock);
    SSL_CTX_free(ctx);
    return false;
  }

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

  {
    std::scoped_lock lock(m_serverMutex);
    m_sslServerCtx = ctx;
    m_listenSocket = static_cast<uintptr_t>(sock);
    m_serverPort = ntohs(addr.sin_port);
    m_serverCertSha256 = fingerprint;
    m_serverThread = std::thread(&MSWindowsFileTransferManager::serverAcceptLoop, this);
    outPort = m_serverPort;
    outCertSha256 = m_serverCertSha256;
  }

  LOG_INFO("file transfer: started ephemeral LAN TLS server on port %u", outPort);
  return true;
}

void MSWindowsFileTransferManager::stopTlsServer()
{
  std::scoped_lock lifecycleLock(m_serverLifecycleMutex);
  stopTlsServerLocked();
}

void MSWindowsFileTransferManager::stopTlsServerLocked()
{
  m_serverStop.store(true);

  SOCKET listenToClose = INVALID_SOCKET;
  std::thread acceptThread;
  {
    std::scoped_lock lock(m_serverMutex);
    if (m_listenSocket != static_cast<uintptr_t>(INVALID_SOCKET)) {
      listenToClose = static_cast<SOCKET>(m_listenSocket);
      m_listenSocket = static_cast<uintptr_t>(INVALID_SOCKET);
    }
    acceptThread = std::move(m_serverThread);
    m_serverPort = 0;
  }

  if (listenToClose != INVALID_SOCKET) {
    ::shutdown(listenToClose, SD_BOTH);
    closesocket(listenToClose);
  }
  if (acceptThread.joinable()) {
    acceptThread.join();
  }

  // Wake all blocking SSL calls on active client sockets before joining workers
  std::vector<SOCKET> activeSockets;
  {
    std::scoped_lock lock(m_activeSocketsMutex);
    activeSockets.reserve(m_activeClientSockets.size());
    for (uintptr_t h : m_activeClientSockets) {
      activeSockets.push_back(static_cast<SOCKET>(h));
    }
    m_activeClientSockets.clear();
  }
  for (SOCKET s : activeSockets) {
    ::shutdown(s, SD_BOTH);
    closesocket(s);
  }

  // Join EVERY worker thread before freeing SSL_CTX or calling WSACleanup
  std::vector<std::unique_ptr<ServerWorker>> workersToJoin;
  {
    std::scoped_lock lock(m_workersMutex);
    workersToJoin = std::move(m_serverWorkers);
    m_serverWorkers.clear();
  }
  for (auto &w : workersToJoin) {
    if (w && w->thread.joinable()) {
      w->thread.join();
    }
  }

  {
    std::scoped_lock lock(m_activeSocketsMutex);
    m_activeConnectionsPerIp.clear();
  }

  {
    std::scoped_lock lock(m_serverMutex);
    if (m_sslServerCtx != nullptr) {
      SSL_CTX_free(static_cast<SSL_CTX *>(m_sslServerCtx));
      m_sslServerCtx = nullptr;
    }
    m_serverCertSha256 = {};
  }
}

void MSWindowsFileTransferManager::pruneFinishedWorkers()
{
  std::vector<std::unique_ptr<ServerWorker>> finishedWorkers;
  {
    std::scoped_lock lock(m_workersMutex);
    auto it = m_serverWorkers.begin();
    while (it != m_serverWorkers.end()) {
      if (*it && (*it)->finished.load(std::memory_order_acquire)) {
        finishedWorkers.push_back(std::move(*it));
        it = m_serverWorkers.erase(it);
      } else {
        ++it;
      }
    }
  }
  for (auto &w : finishedWorkers) {
    if (w && w->thread.joinable()) {
      w->thread.join();
    }
  }
}

void MSWindowsFileTransferManager::serverAcceptLoop()
{
  while (!m_serverStop.load()) {
    pruneFinishedWorkers();

    SOCKET listenSock = INVALID_SOCKET;
    bool shouldStopIdle = false;
    {
      std::scoped_lock serverLock(m_serverMutex);
      listenSock = static_cast<SOCKET>(m_listenSocket);
      if (listenSock != INVALID_SOCKET && m_activeServerWorkers.load() == 0) {
        std::scoped_lock offersLock(m_offersMutex);
        const auto now = std::chrono::steady_clock::now();
        while (!m_outgoingOffers.empty() && (now - m_outgoingOffers.front().createdAt) > kOfferTtl) {
          m_outgoingOffers.pop_front();
        }
        if (m_outgoingOffers.empty()) {
          m_listenSocket = static_cast<uintptr_t>(INVALID_SOCKET);
          m_serverPort = 0;
          m_serverStop.store(true);
          shouldStopIdle = true;
        }
      }
    }
    if (shouldStopIdle) {
      if (listenSock != INVALID_SOCKET) {
        ::shutdown(listenSock, SD_BOTH);
        closesocket(listenSock);
      }
      LOG_INFO("file transfer: stopped idle ephemeral LAN TLS server (all offers expired)");
      break;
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

    sockaddr_in peerAddr = {};
    int peerAddrLen = sizeof(peerAddr);
    SOCKET clientSock = accept(listenSock, reinterpret_cast<sockaddr *>(&peerAddr), &peerAddrLen);
    if (clientSock == INVALID_SOCKET) {
      continue;
    }

    const uint32_t peerIp = peerAddr.sin_addr.s_addr;
    {
      std::scoped_lock lock(m_activeSocketsMutex);
      if (m_serverStop.load() || m_activeServerWorkers.load() >= kMaxConcurrentWorkers) {
        closesocket(clientSock);
        continue;
      }
      const auto ipIt = m_activeConnectionsPerIp.find(peerIp);
      if (ipIt != m_activeConnectionsPerIp.end() && ipIt->second >= kMaxConcurrentConnectionsPerIp) {
        closesocket(clientSock);
        continue;
      }
      ++m_activeConnectionsPerIp[peerIp];
      m_activeClientSockets.insert(static_cast<uintptr_t>(clientSock));
      m_activeServerWorkers.fetch_add(1);
    }

    auto worker = std::make_unique<ServerWorker>();
    std::atomic<bool> *finishedFlag = &worker->finished;
    worker->thread = std::thread([this, handle = static_cast<uintptr_t>(clientSock), peerIp, finishedFlag]() {
      handleIncomingClient(handle, peerIp);
      finishedFlag->store(true, std::memory_order_release);
    });
    {
      std::scoped_lock lock(m_workersMutex);
      m_serverWorkers.push_back(std::move(worker));
    }
  }
}

void MSWindowsFileTransferManager::handleIncomingClient(uintptr_t clientSockHandle, uint32_t peerIp)
{
  SOCKET sock = static_cast<SOCKET>(clientSockHandle);
  SSL *ssl = nullptr;

  auto cleanup = [&]() {
    if (ssl != nullptr) {
      if (!m_serverStop.load()) {
        SSL_shutdown(ssl);
      }
      SSL_free(ssl);
      ssl = nullptr;
    }

    bool shouldClose = false;
    {
      std::scoped_lock lock(m_activeSocketsMutex);
      shouldClose = (m_activeClientSockets.erase(clientSockHandle) > 0);
      auto it = m_activeConnectionsPerIp.find(peerIp);
      if (it != m_activeConnectionsPerIp.end()) {
        if (--it->second <= 0) {
          m_activeConnectionsPerIp.erase(it);
        }
      }
    }
    if (shouldClose) {
      ::shutdown(sock, SD_BOTH);
      closesocket(sock);
    }
    m_activeServerWorkers.fetch_sub(1);
  };

  SSL_CTX *ctx = nullptr;
  {
    std::scoped_lock lock(m_serverMutex);
    ctx = static_cast<SSL_CTX *>(m_sslServerCtx);
  }
  if (ctx == nullptr) {
    cleanup();
    return;
  }

  ssl = SSL_new(ctx);
  if (ssl == nullptr) {
    cleanup();
    return;
  }
  SSL_set_fd(ssl, static_cast<int>(sock));

  const auto shouldCancel = [this]() { return m_serverStop.load(); };

  // Enforce strict total wall-clock deadline across TLS handshake + 37-byte token authentication
  u_long nonBlocking = 1;
  if (ioctlsocket(sock, FIONBIO, &nonBlocking) != 0) {
    cleanup();
    return;
  }

  const auto authDeadline = std::chrono::steady_clock::now() + kAuthDeadline;
  if (!sslAcceptWithDeadline(ssl, sock, authDeadline, shouldCancel)) {
    cleanup();
    return;
  }

  char req[37];
  if (!sslReadExactWithDeadline(ssl, sock, req, sizeof(req), authDeadline, shouldCancel)) {
    cleanup();
    return;
  }

  u_long blocking = 0;
  if (ioctlsocket(sock, FIONBIO, &blocking) != 0) {
    cleanup();
    return;
  }

  // Short timeout for error status reply before full data socket configuration
  const DWORD authReplyTimeout = 1000;
  setsockopt(
      sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&authReplyTimeout), sizeof(authReplyTimeout)
  );
  setsockopt(
      sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&authReplyTimeout), sizeof(authReplyTimeout)
  );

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

  configureDataSocket(sock);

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
    const DWORD entryAttrs = GetFileAttributesW(e.sourcePath.c_str());
    if (entryAttrs == INVALID_FILE_ATTRIBUTES || (entryAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (!e.sourceRoot.empty() && hasReparsePointBetween(e.sourceRoot, e.sourcePath))) {
      LOG_WARN("file transfer: sender rejected reparse point or missing entry %s", e.relPathUtf8.c_str());
      cleanup();
      return;
    }

    if (!sslWriteU8(ssl, e.isDir ? 1 : 0, shouldCancel) ||
        !sslWriteU32(ssl, static_cast<uint32_t>(e.relPathUtf8.size()), shouldCancel) ||
        !sslWriteAll(ssl, e.relPathUtf8.data(), e.relPathUtf8.size(), shouldCancel) ||
        !sslWriteU64(ssl, e.isDir ? 0ULL : e.fileSize, shouldCancel)) {
      cleanup();
      return;
    }

    if (!e.isDir && e.fileSize > 0) {
      HANDLE hFile = openRegularSourceFileNoReparse(e.sourcePath, e.sourceRoot);
      if (hFile == INVALID_HANDLE_VALUE) {
        LOG_WARN("file transfer: sender could not safely open %s", e.relPathUtf8.c_str());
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
    return m_cancelPull.load() || (cancelFlag != nullptr && cancelFlag->load());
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
  const uint64_t maxTransferBytes = effectiveMaxLanTransferBytes();
  if (offer.totalBytes > maxTransferBytes) {
    LOG_WARN(
        "file transfer: rejected LAN offer exceeding byte cap (%llu > %llu bytes)",
        static_cast<unsigned long long>(offer.totalBytes), static_cast<unsigned long long>(maxTransferBytes)
    );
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
  SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);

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
    removePathSafely(transferDir);
  };

  if (!hasSufficientDiskSpace(transferDir, offer.totalBytes)) {
    LOG_WARN(
        "file transfer: insufficient free disk space for LAN transfer (%llu bytes)",
        static_cast<unsigned long long>(offer.totalBytes)
    );
    abortTransfer();
    return false;
  }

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

    const std::filesystem::path safeRelPath(safeRel);
    const std::filesystem::path targetPath = transferDir / safeRelPath;
    if (isDir != 0) {
      if (fileSize != 0 || !createSubdirectoriesSafely(transferDir, safeRelPath)) {
        abortTransfer();
        return false;
      }
    } else {
      if (fileSize > maxTransferBytes || totalReceived > maxTransferBytes - fileSize) {
        LOG_WARN(
            "file transfer: LAN stream exceeded max transfer byte cap (%llu bytes)",
            static_cast<unsigned long long>(maxTransferBytes)
        );
        abortTransfer();
        return false;
      }
      if (offer.totalBytes > 0 && (fileSize > offer.totalBytes || totalReceived > offer.totalBytes - fileSize)) {
        LOG_WARN(
            "file transfer: LAN stream exceeded advertised offer total (%llu bytes)",
            static_cast<unsigned long long>(offer.totalBytes)
        );
        abortTransfer();
        return false;
      }
      if (!hasSufficientDiskSpace(transferDir, fileSize)) {
        LOG_WARN(
            "file transfer: insufficient free disk space for LAN entry (%llu bytes)",
            static_cast<unsigned long long>(fileSize)
        );
        abortTransfer();
        return false;
      }

      if (!createSubdirectoriesSafely(transferDir, safeRelPath.parent_path())) {
        abortTransfer();
        return false;
      }
      HANDLE hFile = CreateFileW(
          targetPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr
      );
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
    return m_cancelPull.load() || m_offerGeneration.load() != expectedGen;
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
  std::filesystem::path rootOverride;
  bool needStartupCleanup = false;
  {
    std::scoped_lock lock(m_configMutex);
    if (!m_stagingRootOverride.empty()) {
      rootOverride = m_stagingRootOverride;
    }
    needStartupCleanup = !m_cleanedStartup;
    m_cleanedStartup = true;
  }

  ProcessSecurityContext secCtx;
  if (!queryProcessSecurityContext(secCtx)) {
    LOG_WARN("file transfer: failed to query process security context for staging root");
    return {};
  }

  std::filesystem::path root;
  if (!rootOverride.empty()) {
    const std::wstring sddl = buildRestrictiveSddl(secCtx.isElevated, secCtx.processUserSidStr, false);
    const std::filesystem::path normOverride = normalizeWindowsPath(rootOverride);
    if (ensureSecureDirectory(normOverride, sddl, secCtx) && verifyDirectoryWritable(normOverride)) {
      root = normOverride;
    }
  } else if (secCtx.isElevated) {
    DWORD activeSessionId = 0xFFFFFFFFu;
    std::wstring activeUserSidStr;
    if (!queryActiveConsoleUserSid(activeSessionId, activeUserSidStr) && !secCtx.isSystem) {
      activeUserSidStr = secCtx.processUserSidStr;
    }

    wchar_t programDataEnv[MAX_PATH] = {};
    const DWORD envLen = GetEnvironmentVariableW(L"ProgramData", programDataEnv, MAX_PATH);
    const std::filesystem::path programDataBase = normalizeWindowsPath(
        (envLen > 0 && envLen < MAX_PATH) ? std::filesystem::path(programDataEnv)
                                          : std::filesystem::path(L"C:\\ProgramData")
    );

    const std::filesystem::path deskflowSystemDir = programDataBase / L"Deskflow";
    const std::filesystem::path baseTransferDir = deskflowSystemDir / L"FileTransfer";
    if (!hasReparsePointInPath(baseTransferDir) && ensureParentDirectoriesNoReparse(deskflowSystemDir) &&
        verifyDirectoryOwnerAndNotReparse(deskflowSystemDir, secCtx)) {
      if (activeSessionId != 0xFFFFFFFFu) {
        const std::wstring baseSddl = buildRestrictiveSddl(true, activeUserSidStr, true);
        const std::wstring sessionSddl = buildRestrictiveSddl(true, activeUserSidStr, false);
        const std::filesystem::path sessionDir = baseTransferDir / (L"session_" + std::to_wstring(activeSessionId));
        if (ensureSecureDirectory(baseTransferDir, baseSddl, secCtx) &&
            ensureSecureDirectory(sessionDir, sessionSddl, secCtx) && verifyDirectoryWritable(sessionDir)) {
          root = sessionDir;
        }
      } else {
        const std::wstring dirSddl = buildRestrictiveSddl(true, activeUserSidStr, false);
        if (ensureSecureDirectory(baseTransferDir, dirSddl, secCtx) && verifyDirectoryWritable(baseTransferDir)) {
          root = baseTransferDir;
        }
      }
    }

    if (root.empty()) {
      wchar_t tempPath[MAX_PATH] = {};
      const DWORD len = GetTempPathW(MAX_PATH, tempPath);
      if (len > 0 && len < MAX_PATH) {
        const std::filesystem::path fallbackDir =
            normalizeWindowsPath(std::filesystem::path(tempPath) / L"DeskflowFileTransfer");
        const std::wstring fallbackSddl = buildRestrictiveSddl(true, activeUserSidStr, false);
        if (ensureSecureDirectory(fallbackDir, fallbackSddl, secCtx) && verifyDirectoryWritable(fallbackDir)) {
          root = fallbackDir;
        }
      }
    }
  } else {
    const std::wstring userSddl = buildRestrictiveSddl(false, secCtx.processUserSidStr, false);

    wchar_t localAppData[MAX_PATH] = {};
    const DWORD appDataLen = GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH);
    if (appDataLen > 0 && appDataLen < MAX_PATH) {
      const std::filesystem::path appDataDir =
          normalizeWindowsPath(std::filesystem::path(localAppData) / L"Deskflow" / L"FileTransfer");
      if (ensureSecureDirectory(appDataDir, userSddl, secCtx) && verifyDirectoryWritable(appDataDir)) {
        root = appDataDir;
      }
    }

    if (root.empty()) {
      wchar_t tempPath[MAX_PATH] = {};
      const DWORD len = GetTempPathW(MAX_PATH, tempPath);
      if (len > 0 && len < MAX_PATH) {
        const std::filesystem::path fallbackDir =
            normalizeWindowsPath(std::filesystem::path(tempPath) / L"DeskflowFileTransfer");
        if (ensureSecureDirectory(fallbackDir, userSddl, secCtx) && verifyDirectoryWritable(fallbackDir)) {
          root = fallbackDir;
        }
      }
    }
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

  std::array<uint8_t, 16> rnd = {};
  if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
    LOG_WARN("file transfer: RAND_bytes failed while creating transfer directory");
    return {};
  }

  const std::wstring dirName = L"tx_" + bytesToHexWide(rnd.data(), rnd.size());
  const std::filesystem::path transferDir = root / dirName;

  if (!CreateDirectoryW(transferDir.c_str(), nullptr)) {
    LOG_WARN("file transfer: failed to create unique transfer directory (err=%lu)", GetLastError());
    return {};
  }

  const DWORD attrs = GetFileAttributesW(transferDir.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return {};
  }
  return transferDir;
}

void MSWindowsFileTransferManager::cleanupOldTransfers(const std::filesystem::path &root, bool removeAll)
{
  const DWORD rootAttrs = GetFileAttributesW(root.c_str());
  if (rootAttrs == INVALID_FILE_ATTRIBUTES || (rootAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
      (rootAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return;
  }

  struct DirInfo
  {
    std::filesystem::path path;
    uint64_t mtime = 0;
  };
  std::vector<DirInfo> dirs;

  const std::wstring pattern = (root / L"*").wstring();
  WIN32_FIND_DATAW ffd = {};
  HANDLE hFind = FindFirstFileW(pattern.c_str(), &ffd);
  if (hFind == INVALID_HANDLE_VALUE) {
    return;
  }

  do {
    if (std::wcscmp(ffd.cFileName, L".") == 0 || std::wcscmp(ffd.cFileName, L"..") == 0) {
      continue;
    }
    const std::filesystem::path childPath = root / ffd.cFileName;
    const DWORD childAttrs = GetFileAttributesW(childPath.c_str());
    if (childAttrs == INVALID_FILE_ATTRIBUTES) {
      continue;
    }
    const bool isReparse =
        (childAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    if (isReparse) {
      // Unlink unexpected reparse points without traversing into their targets
      removePathSafely(childPath);
      continue;
    }
    if ((childAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
      continue;
    }
    ULARGE_INTEGER mtime = {};
    mtime.LowPart = ffd.ftLastWriteTime.dwLowDateTime;
    mtime.HighPart = ffd.ftLastWriteTime.dwHighDateTime;
    dirs.push_back(DirInfo{childPath, mtime.QuadPart});
  } while (FindNextFileW(hFind, &ffd));
  FindClose(hFind);

  if (removeAll) {
    for (const auto &d : dirs) {
      removePathSafely(d.path);
    }
    return;
  }

  // Sort newest first; keep at most kMaxKeepTransferDirs recent directories and prune stale ones
  std::sort(dirs.begin(), dirs.end(), [](const DirInfo &a, const DirInfo &b) { return a.mtime > b.mtime; });

  FILETIME nowFt = {};
  GetSystemTimeAsFileTime(&nowFt);
  ULARGE_INTEGER nowTicks = {};
  nowTicks.LowPart = nowFt.dwLowDateTime;
  nowTicks.HighPart = nowFt.dwHighDateTime;
  const uint64_t staleTicks =
      static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(kStaleTransferAge).count()) * 10000000ULL;

  for (size_t i = 0; i < dirs.size(); ++i) {
    const bool tooMany = i >= kMaxKeepTransferDirs;
    const bool tooOld = (nowTicks.QuadPart > dirs[i].mtime) && ((nowTicks.QuadPart - dirs[i].mtime) > staleTicks);
    if (tooMany || tooOld) {
      removePathSafely(dirs[i].path);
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
