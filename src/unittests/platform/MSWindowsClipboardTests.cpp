/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Chris Rizzitello <sithlord48@gmail.com>
 * SPDX-FileCopyrightText: (C) 2012 - 2016 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2002 Chris Schoeneman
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

#include "MSWindowsClipboardTests.h"

#include "platform/MSWindowsClipboard.h"
#include "platform/MSWindowsClipboardBitmapConverter.h"
#include "platform/MSWindowsClipboardPNGConverter.h"
#include "platform/MSWindowsFileTransferManager.h"

#include <QBuffer>
#include <QByteArray>
#include <QImage>
#include <QProcess>
#include <QTemporaryDir>
#include <QtEndian>

#ifdef X509_NAME
#undef X509_NAME
#endif
#ifdef X509_EXTENSIONS
#undef X509_EXTENSIONS
#endif
#ifdef X509_CERT_PAIR
#undef X509_CERT_PAIR
#endif

#include <openssl/ssl.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>

namespace {

uint32_t computePngCrc32(const uint8_t *data, size_t len)
{
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; ++i) {
    crc ^= static_cast<uint32_t>(data[i]);
    for (int bit = 0; bit < 8; ++bit) {
      crc = (crc & 1u) != 0 ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
  }
  return crc ^ 0xFFFFFFFFu;
}

std::string buildPngWithDeclaredDimensions(uint32_t width, uint32_t height)
{
  QImage img(1, 1, QImage::Format_RGB32);
  img.fill(QColor(0x10, 0x20, 0x30));
  QByteArray pngBytes;
  QBuffer buf(&pngBytes);
  if (!buf.open(QIODevice::WriteOnly) || !img.save(&buf, "PNG", 80)) {
    return {};
  }
  std::string png(pngBytes.constData(), static_cast<size_t>(pngBytes.size()));
  if (png.size() < 33) {
    return {};
  }
  auto *raw = reinterpret_cast<uint8_t *>(png.data());
  qToBigEndian<quint32>(width, raw + 16);
  qToBigEndian<quint32>(height, raw + 20);
  const uint32_t crc = computePngCrc32(raw + 12, 17);
  qToBigEndian<quint32>(crc, raw + 29);
  return png;
}

HGLOBAL allocHGlobalFromBytes(const void *data, size_t len)
{
  HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, len);
  if (hMem == nullptr) {
    return nullptr;
  }
  void *ptr = GlobalLock(hMem);
  if (ptr == nullptr) {
    GlobalFree(hMem);
    return nullptr;
  }
  if (len > 0) {
    std::memcpy(ptr, data, len);
  }
  GlobalUnlock(hMem);
  return hMem;
}

} // namespace

void MSWindowsClipboardTests::initTestCase()
{
  m_log.setFilter(LogLevel::Level::Verbose);

  MSWindowsClipboard clipboard(NULL);

  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.empty());
}

void MSWindowsClipboardTests::cleanupTestCase()
{
  auto &mgr = MSWindowsFileTransferManager::instance();
  mgr.shutdown();
  mgr.setInlineThresholdOverrideForTests(0);
  mgr.setMaxLanTransferBytesForTests(0);
  mgr.setIncludeLoopbackForTests(false);
  mgr.setStagingRootForTests({});
  initTestCase();
}

void MSWindowsClipboardTests::emptyUnusedClipboard()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.emptyUnowned());
}

void MSWindowsClipboardTests::emptyOpenCalled()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.empty());
}

void MSWindowsClipboardTests::emptySingleFormat()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));

  clipboard.add(IClipboard::Format::Text, m_testString);
  QVERIFY(clipboard.empty());
  QVERIFY(!clipboard.has(IClipboard::Format::Text));
}

void MSWindowsClipboardTests::addValue()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));

  clipboard.add(IClipboard::Format::Text, m_testString);
  QCOMPARE(clipboard.get(IClipboard::Format::Text), m_testString);
}

void MSWindowsClipboardTests::replaceValue()
{
  using enum IClipboard::Format;

  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));

  clipboard.add(Text, m_testString);
  clipboard.add(Text, m_testString2);

  QCOMPARE(clipboard.get(Text), m_testString2);
}

void MSWindowsClipboardTests::openTimeIsOne()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(1));
}

void MSWindowsClipboardTests::closeIsOpen()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(1));
  clipboard.close();
}

void MSWindowsClipboardTests::getTimeOpenWithNoEmpty()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(1));
  // this behavior is different to that of Clipboard which only
  // returns the value passed into open(t) after empty() is called.
  QCOMPARE(clipboard.getTime(), 1);
}

void MSWindowsClipboardTests::getTimeOpenAndEmpty()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(1));
  QVERIFY(clipboard.empty());
  QCOMPARE(clipboard.getTime(), 1);
}

void MSWindowsClipboardTests::has_withFormatAdded()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.empty());

  clipboard.add(IClipboard::Format::Text, m_testString);
  QVERIFY(clipboard.has(IClipboard::Format::Text));
}

void MSWindowsClipboardTests::has_withNoFormatAdded()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.empty());
  QCOMPARE(clipboard.get(IClipboard::Format::Text), "");
}

void MSWindowsClipboardTests::getNonEmptyText()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.empty());

  clipboard.add(IClipboard::Format::Text, m_testString);
  QCOMPARE(clipboard.get(IClipboard::Format::Text), m_testString);
}

void MSWindowsClipboardTests::isOwnedByDeskflow()
{
  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.isOwnedByDeskflow());
}

void MSWindowsClipboardTests::normalisesMalformedMacBitmap()
{
  // A 1x1 top-down macOS DIB that incorrectly declares a V5 header.
  constexpr qsizetype headerSize = sizeof(BITMAPINFOHEADER);
  std::string dib(headerSize + 4, '\0');
  auto *raw = reinterpret_cast<quint8 *>(&dib[0]);
  qToLittleEndian<quint32>(sizeof(BITMAPV5HEADER), raw); // claims V5 but only has an INFOHEADER
  qToLittleEndian<quint32>(1, raw + 4);
  qToLittleEndian<quint32>(-1, raw + 8);
  qToLittleEndian<quint16>(1, raw + 12);
  qToLittleEndian<quint16>(32, raw + 14);
  qToLittleEndian<quint32>(BI_BITFIELDS, raw + 16);
  raw[headerSize + 3] = 0xff;

  MSWindowsClipboardBitmapConverter converter;
  const auto handle = converter.fromIClipboard(dib);
  QVERIFY(handle != nullptr);
  QCOMPARE(GlobalSize(handle), SIZE_T(headerSize + 4));
  const auto *result = static_cast<const quint8 *>(GlobalLock(handle));
  QVERIFY(result != nullptr);
  QCOMPARE(qFromLittleEndian<quint32>(result), quint32(headerSize));
  QCOMPARE(qFromLittleEndian<quint32>(result + 16), quint32(BI_RGB));
  QCOMPARE(result[headerSize + 3], quint8(0xff));
  GlobalUnlock(handle);
  GlobalFree(handle);
}

void MSWindowsClipboardTests::preservesHealthyMacV5Bitmap()
{
  // A complete 1x1 top-down macOS V5 DIB with BGRA colour masks and one pixel.
  constexpr qsizetype headerSize = sizeof(BITMAPV5HEADER);
  std::string dib(headerSize + 4, '\0');
  auto *raw = reinterpret_cast<quint8 *>(&dib[0]);
  qToLittleEndian<quint32>(headerSize, raw);
  qToLittleEndian<quint32>(1, raw + 4);
  qToLittleEndian<quint32>(-1, raw + 8);
  qToLittleEndian<quint16>(1, raw + 12);
  qToLittleEndian<quint16>(32, raw + 14);
  qToLittleEndian<quint32>(BI_BITFIELDS, raw + 16);
  qToLittleEndian<quint32>(0x00ff0000, raw + 40);
  qToLittleEndian<quint32>(0x0000ff00, raw + 44);
  qToLittleEndian<quint32>(0x000000ff, raw + 48);
  qToLittleEndian<quint32>(0xff000000, raw + 52);
  raw[headerSize] = 0x12;
  raw[headerSize + 1] = 0x34;
  raw[headerSize + 2] = 0x56;
  raw[headerSize + 3] = 0x78;

  MSWindowsClipboardBitmapConverter converter;
  const auto handle = converter.fromIClipboard(dib);
  QVERIFY(handle != nullptr);
  QCOMPARE(GlobalSize(handle), SIZE_T(dib.size()));
  const auto *result = static_cast<const char *>(GlobalLock(handle));
  QVERIFY(result != nullptr);
  QCOMPARE(std::string(result, GlobalSize(handle)), dib);
  GlobalUnlock(handle);
  GlobalFree(handle);
}

void MSWindowsClipboardTests::pngPassthroughTrimsTrailingPadding()
{
  QImage img(2, 2, QImage::Format_RGB32);
  img.setPixelColor(0, 0, QColor(0x11, 0x22, 0x33));
  img.setPixelColor(1, 0, QColor(0x44, 0x55, 0x66));
  img.setPixelColor(0, 1, QColor(0x77, 0x88, 0x99));
  img.setPixelColor(1, 1, QColor(0xaa, 0xbb, 0xcc));

  QByteArray pngBytes;
  QBuffer buf(&pngBytes);
  QVERIFY(buf.open(QIODevice::WriteOnly));
  QVERIFY(img.save(&buf, "PNG", 90));

  const std::string exactPng(pngBytes.constData(), static_cast<size_t>(pngBytes.size()));
  std::string padded = exactPng;
  padded.append(16, '\0');

  HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, padded.size());
  QVERIFY(hMem != nullptr);
  void *ptr = GlobalLock(hMem);
  QVERIFY(ptr != nullptr);
  std::memcpy(ptr, padded.data(), padded.size());
  GlobalUnlock(hMem);

  MSWindowsClipboardPNGConverter converter;
  const std::string out = converter.toIClipboard(hMem);
  GlobalFree(hMem);

  QCOMPARE(out.size(), exactPng.size());
  QCOMPARE(out, exactPng);
}

void MSWindowsClipboardTests::pngDibRoundTrip()
{
  QImage img(64, 64, QImage::Format_RGB32);
  img.fill(QColor(0x20, 0x40, 0x60));
  img.setPixelColor(0, 0, QColor(0x10, 0x20, 0x30));
  img.setPixelColor(1, 0, QColor(0x40, 0x50, 0x60));
  img.setPixelColor(0, 1, QColor(0x70, 0x80, 0x90));
  img.setPixelColor(1, 1, QColor(0xa0, 0xb0, 0xc0));

  QByteArray pngBytes;
  QBuffer buf(&pngBytes);
  QVERIFY(buf.open(QIODevice::WriteOnly));
  QVERIFY(img.save(&buf, "PNG", 80));
  const std::string png(pngBytes.constData(), static_cast<size_t>(pngBytes.size()));

  HANDLE hDib = MSWindowsClipboardPNGConverter::pngToDibHandle(png);
  QVERIFY(hDib != nullptr);
  const std::string reencoded = MSWindowsClipboardPNGConverter::dibHandleToPng(hDib);
  GlobalFree(hDib);
  QVERIFY(MSWindowsClipboardPNGConverter::isPngData(reencoded));
  // 64x64x3 raw RGB is 12,288 bytes; verify real zlib compression is active (not level 0).
  QVERIFY(reencoded.size() < 2048);

  QImage decoded;
  QVERIFY(
      decoded.loadFromData(reinterpret_cast<const uchar *>(reencoded.data()), static_cast<int>(reencoded.size()), "PNG")
  );
  QCOMPARE(decoded.width(), 64);
  QCOMPARE(decoded.height(), 64);
  QCOMPARE(decoded.pixelColor(0, 0), QColor(0x10, 0x20, 0x30));
  QCOMPARE(decoded.pixelColor(1, 0), QColor(0x40, 0x50, 0x60));
  QCOMPARE(decoded.pixelColor(0, 1), QColor(0x70, 0x80, 0x90));
  QCOMPARE(decoded.pixelColor(1, 1), QColor(0xa0, 0xb0, 0xc0));
  QCOMPARE(decoded.pixelColor(63, 63), QColor(0x20, 0x40, 0x60));
}

void MSWindowsClipboardTests::pngToDibRejectsDecompressionBomb()
{
  // 10000x10000 RGBA = 400 MiB > 128 MiB decoded budget (even though <= 16384 per side)
  const std::string budgetBomb = buildPngWithDeclaredDimensions(10000, 10000);
  QVERIFY(MSWindowsClipboardPNGConverter::isPngData(budgetBomb));
  QVERIFY(MSWindowsClipboardPNGConverter::pngToDibHandle(budgetBomb) == nullptr);

  // Dimension exceeding kMaxImageDimension (16384)
  const std::string dimBomb = buildPngWithDeclaredDimensions(20000, 1);
  QVERIFY(MSWindowsClipboardPNGConverter::isPngData(dimBomb));
  QVERIFY(MSWindowsClipboardPNGConverter::pngToDibHandle(dimBomb) == nullptr);
}

void MSWindowsClipboardTests::dibToPngRejectsMalformedDib()
{
  // Truncated DIB smaller than sizeof(BITMAPINFOHEADER) must never reach BitmapConverter fallback
  const char tiny[12] = {0};
  HGLOBAL hTiny = allocHGlobalFromBytes(tiny, sizeof(tiny));
  QVERIFY(hTiny != nullptr);
  QVERIFY(MSWindowsClipboardPNGConverter::dibHandleToPng(hTiny).empty());
  GlobalFree(hTiny);

  // Oversized dimensions (10000x10000x4 > 128 MiB) must be rejected
  BITMAPINFOHEADER oversized = {};
  oversized.biSize = sizeof(BITMAPINFOHEADER);
  oversized.biWidth = 10000;
  oversized.biHeight = 10000;
  oversized.biPlanes = 1;
  oversized.biBitCount = 32;
  oversized.biCompression = BI_RGB;
  HGLOBAL hOversized = allocHGlobalFromBytes(&oversized, sizeof(oversized));
  QVERIFY(hOversized != nullptr);
  QVERIFY(MSWindowsClipboardPNGConverter::dibHandleToPng(hOversized).empty());
  GlobalFree(hOversized);

  // Invalid biHeight == INT_MIN and invalid biBitCount must be rejected
  BITMAPINFOHEADER badHeader = {};
  badHeader.biSize = sizeof(BITMAPINFOHEADER);
  badHeader.biWidth = 4;
  badHeader.biHeight = std::numeric_limits<LONG>::min();
  badHeader.biPlanes = 1;
  badHeader.biBitCount = 8;
  badHeader.biCompression = BI_RGB;
  HGLOBAL hMinHeight = allocHGlobalFromBytes(&badHeader, sizeof(badHeader));
  QVERIFY(hMinHeight != nullptr);
  QVERIFY(MSWindowsClipboardPNGConverter::dibHandleToPng(hMinHeight).empty());
  GlobalFree(hMinHeight);

  badHeader.biHeight = 4;
  badHeader.biBitCount = 64;
  HGLOBAL hBadBpp = allocHGlobalFromBytes(&badHeader, sizeof(badHeader));
  QVERIFY(hBadBpp != nullptr);
  QVERIFY(MSWindowsClipboardPNGConverter::dibHandleToPng(hBadBpp).empty());
  GlobalFree(hBadBpp);

  badHeader.biBitCount = 8;
  badHeader.biClrUsed = 9999;
  HGLOBAL hBadClr = allocHGlobalFromBytes(&badHeader, sizeof(badHeader));
  QVERIFY(hBadClr != nullptr);
  QVERIFY(MSWindowsClipboardPNGConverter::dibHandleToPng(hBadClr).empty());
  GlobalFree(hBadClr);
}

void MSWindowsClipboardTests::prefersPngOverRawBitmap()
{
  QImage img(2, 2, QImage::Format_RGB32);
  img.fill(QColor(0x12, 0x34, 0x56));
  QByteArray pngBytes;
  QBuffer buf(&pngBytes);
  QVERIFY(buf.open(QIODevice::WriteOnly));
  QVERIFY(img.save(&buf, "PNG", 90));
  const std::string png(pngBytes.constData(), static_cast<size_t>(pngBytes.size()));

  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.empty());
  clipboard.add(IClipboard::Format::PNG, png);
  QVERIFY(clipboard.has(IClipboard::Format::PNG));
  QVERIFY(!clipboard.has(IClipboard::Format::Bitmap));
  QVERIFY(IsClipboardFormatAvailable(CF_DIB));
  QCOMPARE(clipboard.get(IClipboard::Format::PNG), png);
  clipboard.close();
}

void MSWindowsClipboardTests::fileTransferSanitizesPaths()
{
  std::wstring safe;
  QVERIFY(MSWindowsFileTransferManager::sanitizeRelativePath("docs/report.pdf", safe));
  QCOMPARE(safe, std::wstring(L"docs\\report.pdf"));

  // UTF-8 Chinese filename ("测试/报告.pdf")
  const std::string utf8Chinese = "\xe6\xb5\x8b\xe8\xaf\x95/\xe6\x8a\xa5\xe5\x91\x8a.pdf";
  QVERIFY(MSWindowsFileTransferManager::sanitizeRelativePath(utf8Chinese, safe));
  QVERIFY(!safe.empty());

  // Traversal, absolute paths, drive letters, and Windows reserved device names must be rejected
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("../escape.txt", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("a/../b.txt", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("/etc/passwd", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("C:\\Windows\\win.ini", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("CON", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("folder/NUL.txt", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("folder/COM1", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("bad:name.txt", safe));

  // Trailing whitespace before dot, COM0/LPT0, CONIN$/CONOUT$, and superscript digits must be rejected
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("CON .txt", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("folder/NUL   .bin", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("AUX\xC2\xA0.txt", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("PRN\xE3\x80\x80.log", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("COM0", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("folder/LPT0.txt", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("CONIN$", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("folder/conout$.txt", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("COM\xC2\xB9", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("COM\xC2\xB2.txt", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("COM\xC2\xB3", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("LPT\xC2\xB9", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("LPT\xC2\xB2.log", safe));
  QVERIFY(!MSWindowsFileTransferManager::sanitizeRelativePath("LPT\xC2\xB3", safe));
}

void MSWindowsClipboardTests::fileTransferRejectsNtfsJunctionsAndReparsePoints()
{
  QTemporaryDir srcDir;
  QTemporaryDir secretDir;
  QTemporaryDir stageDir;
  QVERIFY(srcDir.isValid());
  QVERIFY(secretDir.isValid());
  QVERIFY(stageDir.isValid());

  const std::filesystem::path srcRoot = std::filesystem::path(srcDir.path().toStdWString()).make_preferred();
  const std::filesystem::path secretRoot = std::filesystem::path(secretDir.path().toStdWString()).make_preferred();
  const std::filesystem::path stageRoot = std::filesystem::path(stageDir.path().toStdWString()).make_preferred();

  const std::filesystem::path folder = srcRoot / L"shared_folder";
  const std::filesystem::path goodFile = folder / L"good.txt";
  const std::filesystem::path secretFile = secretRoot / L"secret.txt";
  std::filesystem::create_directories(folder);
  {
    std::ofstream out(goodFile, std::ios::binary);
    out << "safe content";
  }
  {
    std::ofstream out(secretFile, std::ios::binary);
    out << "top secret";
  }

  // Create an unprivileged NTFS junction inside the shared folder pointing to secretRoot
  const std::filesystem::path junctionPath = (folder / L"evil_junction").make_preferred();
  const int mklinkRc = QProcess::execute(
      QStringLiteral("cmd.exe"),
      {QStringLiteral("/C"), QStringLiteral("mklink"), QStringLiteral("/J"),
       QString::fromStdWString(junctionPath.wstring()), QString::fromStdWString(secretRoot.wstring())}
  );
  QCOMPARE(mklinkRc, 0);
  const DWORD jAttrs = GetFileAttributesW(junctionPath.c_str());
  QVERIFY(jAttrs != INVALID_FILE_ATTRIBUTES && (jAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0);

  auto &mgr = MSWindowsFileTransferManager::instance();
  mgr.setStagingRootForTests(stageRoot);
  mgr.setInlineThresholdOverrideForTests(1024 * 1024);

  const std::string payload = mgr.serializeFromPaths({folder.wstring()});
  QVERIFY(MSWindowsFileTransferManager::isInlinePayload(payload));

  std::vector<std::wstring> extractedTop;
  QVERIFY(mgr.extractInlinePayload(payload, extractedTop));
  QCOMPARE(extractedTop.size(), static_cast<size_t>(1));

  const std::filesystem::path extractedFolder(extractedTop[0]);
  QVERIFY(std::filesystem::is_regular_file(extractedFolder / L"good.txt"));
  QVERIFY(!std::filesystem::exists(extractedFolder / L"evil_junction"));
  QVERIFY(!std::filesystem::exists(extractedFolder / L"evil_junction" / L"secret.txt"));

  // Verify cleanupOldTransfers unlinks junctions inside staging without deleting junction targets
  const std::filesystem::path staleDir = (stageRoot / L"tx_stale_test").make_preferred();
  std::filesystem::create_directories(staleDir);
  const std::filesystem::path stagedJunction = (staleDir / L"staged_junc").make_preferred();
  const int mklinkStageRc = QProcess::execute(
      QStringLiteral("cmd.exe"),
      {QStringLiteral("/C"), QStringLiteral("mklink"), QStringLiteral("/J"),
       QString::fromStdWString(stagedJunction.wstring()), QString::fromStdWString(secretRoot.wstring())}
  );
  QCOMPARE(mklinkStageRc, 0);
  std::filesystem::last_write_time(staleDir, std::filesystem::file_time_type::clock::now() - std::chrono::hours(1));

  // Trigger cleanupOldTransfers via inline extraction; staleDir must be safely removed without harming secretFile
  std::vector<std::wstring> paths;
  QVERIFY(mgr.extractInlinePayload(payload, paths));
  QVERIFY(!std::filesystem::exists(staleDir));
  QVERIFY(std::filesystem::is_regular_file(secretFile));

  // Clean up test junction before QTemporaryDir destructors run
  RemoveDirectoryW(junctionPath.c_str());
  mgr.setInlineThresholdOverrideForTests(0);
}

void MSWindowsClipboardTests::fileTransferInlineRoundTrip()
{
  QTemporaryDir srcDir;
  QTemporaryDir stageDir;
  QVERIFY(srcDir.isValid());
  QVERIFY(stageDir.isValid());

  const std::filesystem::path srcRoot = std::filesystem::path(srcDir.path().toStdWString());
  const std::filesystem::path stageRoot = std::filesystem::path(stageDir.path().toStdWString());
  const std::filesystem::path folder = srcRoot / L"sample_dir";
  const std::filesystem::path emptySub = folder / L"empty_sub";
  const std::filesystem::path nestedFile = folder / L"sub" / L"hello.bin";
  const std::filesystem::path singleFile = srcRoot / L"note.txt";

  std::filesystem::create_directories(nestedFile.parent_path());
  std::filesystem::create_directories(emptySub);

  const char rawBytes[] = {'n', 'e', 's', 't', 'e', 'd', '\0', '\x01', '\x02', '\xff', '!'};
  const std::string nestedContent(rawBytes, sizeof(rawBytes));
  const std::string noteContent = "hello deskflow hybrid file transfer";
  {
    std::ofstream out(nestedFile, std::ios::binary);
    out.write(nestedContent.data(), static_cast<std::streamsize>(nestedContent.size()));
  }
  {
    std::ofstream out(singleFile, std::ios::binary);
    out.write(noteContent.data(), static_cast<std::streamsize>(noteContent.size()));
  }

  auto &mgr = MSWindowsFileTransferManager::instance();
  mgr.setStagingRootForTests(stageRoot);
  mgr.setInlineThresholdOverrideForTests(1024 * 1024);

  const std::string payload = mgr.serializeFromPaths({folder.wstring(), singleFile.wstring()});
  QVERIFY(MSWindowsFileTransferManager::isInlinePayload(payload));
  QVERIFY(!MSWindowsFileTransferManager::isLanRefPayload(payload));

  MSWindowsClipboard clipboard(NULL);
  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.empty());
  clipboard.add(IClipboard::Format::FileList, payload);
  QVERIFY(clipboard.has(IClipboard::Format::FileList));
  QVERIFY(IsClipboardFormatAvailable(CF_HDROP));

  HANDLE hDrop = GetClipboardData(CF_HDROP);
  QVERIFY(hDrop != nullptr);
  const auto extractedTop = MSWindowsFileTransferManager::readPathsFromHDrop(hDrop);
  clipboard.close();

  QCOMPARE(extractedTop.size(), static_cast<size_t>(2));
  const std::filesystem::path extractedFolder(extractedTop[0]);
  const std::filesystem::path extractedSingle(extractedTop[1]);
  QVERIFY(std::filesystem::is_directory(extractedFolder / L"empty_sub"));
  QVERIFY(std::filesystem::is_regular_file(extractedFolder / L"sub" / L"hello.bin"));
  QVERIFY(std::filesystem::is_regular_file(extractedSingle));

  std::ifstream inNested(extractedFolder / L"sub" / L"hello.bin", std::ios::binary);
  std::string actualNested((std::istreambuf_iterator<char>(inNested)), std::istreambuf_iterator<char>());
  QCOMPARE(actualNested, nestedContent);

  std::ifstream inNote(extractedSingle, std::ios::binary);
  std::string actualNote((std::istreambuf_iterator<char>(inNote)), std::istreambuf_iterator<char>());
  QCOMPARE(actualNote, noteContent);
}

void MSWindowsClipboardTests::fileTransferLanTlsRoundTrip()
{
  QTemporaryDir srcDir;
  QTemporaryDir stageDir;
  QVERIFY(srcDir.isValid());
  QVERIFY(stageDir.isValid());

  const std::filesystem::path srcRoot = std::filesystem::path(srcDir.path().toStdWString());
  const std::filesystem::path stageRoot = std::filesystem::path(stageDir.path().toStdWString());
  const std::filesystem::path bigFile = srcRoot / L"large_sample.bin";

  std::string bigContent(256 * 1024 + 137, '\0');
  for (size_t i = 0; i < bigContent.size(); ++i) {
    bigContent[i] = static_cast<char>((i * 31 + 17) & 0xff);
  }
  {
    std::ofstream out(bigFile, std::ios::binary);
    out.write(bigContent.data(), static_cast<std::streamsize>(bigContent.size()));
  }

  auto &mgr = MSWindowsFileTransferManager::instance();
  mgr.setStagingRootForTests(stageRoot);
  mgr.setInlineThresholdOverrideForTests(1024); // Force LAN TLS path above 1 KiB
  mgr.setIncludeLoopbackForTests(true);

  const std::string payload = mgr.serializeFromPaths({bigFile.wstring()});
  QVERIFY(MSWindowsFileTransferManager::isLanRefPayload(payload));
  QVERIFY(!MSWindowsFileTransferManager::isInlinePayload(payload));
  QVERIFY(payload.size() < 512);

  MSWindowsFileTransferManager::LanOffer offer;
  QVERIFY(MSWindowsFileTransferManager::parseLanRefPayload(payload, offer));
  QVERIFY(offer.port != 0);
  QCOMPARE(offer.totalBytes, static_cast<uint64_t>(bigContent.size()));

  // Valid pull over pinned ephemeral TLS 1.3 + token
  std::vector<std::wstring> pulledPaths;
  QVERIFY(mgr.pullLanOfferToStaging(offer, pulledPaths));
  QCOMPARE(pulledPaths.size(), static_cast<size_t>(1));

  std::ifstream inBig(std::filesystem::path(pulledPaths[0]), std::ios::binary);
  std::string actualBig((std::istreambuf_iterator<char>(inBig)), std::istreambuf_iterator<char>());
  QCOMPARE(actualBig, bigContent);

  // Tampered token must be rejected
  MSWindowsFileTransferManager::LanOffer badToken = offer;
  badToken.token[0] ^= 0x01;
  std::vector<std::wstring> rejectedPaths;
  QVERIFY(!mgr.pullLanOfferToStaging(badToken, rejectedPaths));

  // Tampered certificate SHA-256 fingerprint must be rejected
  MSWindowsFileTransferManager::LanOffer badCert = offer;
  badCert.certSha256[0] ^= 0x01;
  QVERIFY(!mgr.pullLanOfferToStaging(badCert, rejectedPaths));

  mgr.setInlineThresholdOverrideForTests(0);
  mgr.setIncludeLoopbackForTests(false);
}

void MSWindowsClipboardTests::fileTransferLanTlsRejectsTls12()
{
  QTemporaryDir srcDir;
  QTemporaryDir stageDir;
  QVERIFY(srcDir.isValid());
  QVERIFY(stageDir.isValid());

  const std::filesystem::path srcRoot = std::filesystem::path(srcDir.path().toStdWString());
  const std::filesystem::path stageRoot = std::filesystem::path(stageDir.path().toStdWString());
  const std::filesystem::path probeFile = srcRoot / L"tls_probe.bin";
  {
    std::ofstream out(probeFile, std::ios::binary);
    const std::string probeContent(2048, 'T');
    out.write(probeContent.data(), static_cast<std::streamsize>(probeContent.size()));
  }

  auto &mgr = MSWindowsFileTransferManager::instance();
  mgr.setStagingRootForTests(stageRoot);
  mgr.setInlineThresholdOverrideForTests(1024); // Force LAN TLS path above 1 KiB
  mgr.setIncludeLoopbackForTests(true);

  const std::string payload = mgr.serializeFromPaths({probeFile.wstring()});
  MSWindowsFileTransferManager::LanOffer offer;
  QVERIFY(MSWindowsFileTransferManager::parseLanRefPayload(payload, offer));
  QVERIFY(offer.port != 0);

  struct ScopedSocket
  {
    SOCKET fd = INVALID_SOCKET;
    explicit ScopedSocket(SOCKET s) : fd(s) {}
    ScopedSocket(const ScopedSocket &) = delete;
    ScopedSocket &operator=(const ScopedSocket &) = delete;
    ~ScopedSocket() { closesocket(fd); }
  };

  sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(offer.port);
  QVERIFY(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
  const DWORD timeoutMs = 5000;

  // A TLS 1.2-max client must be rejected by the TLS 1.3 LAN server
  {
    ScopedSocket sock(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    QVERIFY(sock.fd != INVALID_SOCKET);
    setsockopt(sock.fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&timeoutMs), sizeof(timeoutMs));
    setsockopt(sock.fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&timeoutMs), sizeof(timeoutMs));
    QCOMPARE(connect(sock.fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)), 0);

    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), &SSL_CTX_free);
    QVERIFY(ctx != nullptr);
    QVERIFY(SSL_CTX_set_max_proto_version(ctx.get(), TLS1_2_VERSION) == 1);

    std::unique_ptr<SSL, decltype(&SSL_free)> ssl(SSL_new(ctx.get()), &SSL_free);
    QVERIFY(ssl != nullptr);
    QCOMPARE(SSL_set_fd(ssl.get(), static_cast<int>(sock.fd)), 1);
    QVERIFY(SSL_connect(ssl.get()) != 1);
  }

  // A TLS 1.3 client must succeed and negotiate TLS 1.3
  {
    ScopedSocket sock(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    QVERIFY(sock.fd != INVALID_SOCKET);
    setsockopt(sock.fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&timeoutMs), sizeof(timeoutMs));
    setsockopt(sock.fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&timeoutMs), sizeof(timeoutMs));
    QCOMPARE(connect(sock.fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)), 0);

    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), &SSL_CTX_free);
    QVERIFY(ctx != nullptr);
    QVERIFY(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) == 1);

    std::unique_ptr<SSL, decltype(&SSL_free)> ssl(SSL_new(ctx.get()), &SSL_free);
    QVERIFY(ssl != nullptr);
    QCOMPARE(SSL_set_fd(ssl.get(), static_cast<int>(sock.fd)), 1);
    QCOMPARE(SSL_connect(ssl.get()), 1);
    QCOMPARE(SSL_version(ssl.get()), TLS1_3_VERSION);
    SSL_shutdown(ssl.get());
  }

  mgr.setInlineThresholdOverrideForTests(0);
  mgr.setIncludeLoopbackForTests(false);
}

void MSWindowsClipboardTests::fileTransferEnforcesLanByteCap()
{
  QTemporaryDir srcDir;
  QTemporaryDir stageDir;
  QVERIFY(srcDir.isValid());
  QVERIFY(stageDir.isValid());

  const std::filesystem::path srcRoot = std::filesystem::path(srcDir.path().toStdWString());
  const std::filesystem::path stageRoot = std::filesystem::path(stageDir.path().toStdWString());
  const std::filesystem::path bigFile = srcRoot / L"capped_sample.bin";
  {
    std::ofstream out(bigFile, std::ios::binary);
    const std::string data(64 * 1024, 'C');
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
  }

  auto &mgr = MSWindowsFileTransferManager::instance();
  mgr.setStagingRootForTests(stageRoot);
  mgr.setInlineThresholdOverrideForTests(1024);
  mgr.setIncludeLoopbackForTests(true);

  const std::string payload = mgr.serializeFromPaths({bigFile.wstring()});
  MSWindowsFileTransferManager::LanOffer offer;
  QVERIFY(MSWindowsFileTransferManager::parseLanRefPayload(payload, offer));
  QCOMPARE(offer.totalBytes, static_cast<uint64_t>(64 * 1024));

  // Cap below offer size must reject immediately
  mgr.setMaxLanTransferBytesForTests(16 * 1024);
  std::vector<std::wstring> pulledPaths;
  QVERIFY(!mgr.pullLanOfferToStaging(offer, pulledPaths));
  QVERIFY(pulledPaths.empty());

  // Offer claiming smaller totalBytes than actual stream must abort and clean up staging dir
  mgr.setMaxLanTransferBytesForTests(0);
  MSWindowsFileTransferManager::LanOffer tamperedOffer = offer;
  tamperedOffer.totalBytes = 1024;
  QVERIFY(!mgr.pullLanOfferToStaging(tamperedOffer, pulledPaths));
  QVERIFY(pulledPaths.empty());

  size_t remainingEntries = 0;
  for (const auto &entry : std::filesystem::directory_iterator(stageRoot)) {
    (void)entry;
    ++remainingEntries;
  }
  QCOMPARE(remainingEntries, static_cast<size_t>(0));

  mgr.clearOutgoingOffers();
  mgr.setInlineThresholdOverrideForTests(0);
  mgr.setMaxLanTransferBytesForTests(0);
  mgr.setIncludeLoopbackForTests(false);
}

void MSWindowsClipboardTests::fileTransferRevokesOutgoingOffersAndStopsServer()
{
  QTemporaryDir srcDir;
  QTemporaryDir stageDir;
  QVERIFY(srcDir.isValid());
  QVERIFY(stageDir.isValid());

  const std::filesystem::path srcRoot = std::filesystem::path(srcDir.path().toStdWString());
  const std::filesystem::path stageRoot = std::filesystem::path(stageDir.path().toStdWString());
  const std::filesystem::path file1 = srcRoot / L"first_lan.bin";
  const std::filesystem::path file2 = srcRoot / L"second_lan.bin";
  const std::filesystem::path smallFile = srcRoot / L"tiny.txt";
  {
    std::ofstream out(file1, std::ios::binary);
    out << std::string(4096, 'A');
  }
  {
    std::ofstream out(file2, std::ios::binary);
    out << std::string(4096, 'B');
  }
  {
    std::ofstream out(smallFile, std::ios::binary);
    out << "tiny";
  }

  auto &mgr = MSWindowsFileTransferManager::instance();
  mgr.setStagingRootForTests(stageRoot);
  mgr.setInlineThresholdOverrideForTests(1024);
  mgr.setIncludeLoopbackForTests(true);

  const std::string payload1 = mgr.publishOutgoingFiles({file1.wstring()});
  MSWindowsFileTransferManager::LanOffer offer1;
  QVERIFY(MSWindowsFileTransferManager::parseLanRefPayload(payload1, offer1));
  QVERIFY(mgr.hasActiveOutgoingOffers());
  QVERIFY(mgr.isTlsServerRunning());

  // Publishing a new LAN file must immediately revoke offer1
  const std::string payload2 = mgr.publishOutgoingFiles({file2.wstring()});
  MSWindowsFileTransferManager::LanOffer offer2;
  QVERIFY(MSWindowsFileTransferManager::parseLanRefPayload(payload2, offer2));
  std::vector<std::wstring> paths;
  QVERIFY(!mgr.pullLanOfferToStaging(offer1, paths));
  QVERIFY(mgr.pullLanOfferToStaging(offer2, paths));

  // Publishing a small inline file must revoke prior LAN offers and stop the listener
  const std::string inlinePayload = mgr.publishOutgoingFiles({smallFile.wstring()});
  QVERIFY(MSWindowsFileTransferManager::isInlinePayload(inlinePayload));
  QVERIFY(!mgr.hasActiveOutgoingOffers());
  QVERIFY(!mgr.isTlsServerRunning());

  // Explicit clearOutgoingOffers must revoke and stop listener
  const std::string payload3 = mgr.publishOutgoingFiles({file1.wstring()});
  QVERIFY(MSWindowsFileTransferManager::isLanRefPayload(payload3));
  QVERIFY(mgr.isTlsServerRunning());
  mgr.clearOutgoingOffers();
  QVERIFY(!mgr.hasActiveOutgoingOffers());
  QVERIFY(!mgr.isTlsServerRunning());

  mgr.setInlineThresholdOverrideForTests(0);
  mgr.setIncludeLoopbackForTests(false);
}

void MSWindowsClipboardTests::fileTransferEnforcesPerIpLimitAndCleanShutdown()
{
  QTemporaryDir srcDir;
  QTemporaryDir stageDir;
  QVERIFY(srcDir.isValid());
  QVERIFY(stageDir.isValid());

  const std::filesystem::path srcRoot = std::filesystem::path(srcDir.path().toStdWString());
  const std::filesystem::path stageRoot = std::filesystem::path(stageDir.path().toStdWString());
  const std::filesystem::path probeFile = srcRoot / L"slowloris_probe.bin";
  {
    std::ofstream out(probeFile, std::ios::binary);
    out << std::string(4096, 'S');
  }

  auto &mgr = MSWindowsFileTransferManager::instance();
  mgr.setStagingRootForTests(stageRoot);
  mgr.setInlineThresholdOverrideForTests(1024);
  mgr.setIncludeLoopbackForTests(true);

  const std::string payload = mgr.publishOutgoingFiles({probeFile.wstring()});
  MSWindowsFileTransferManager::LanOffer offer;
  QVERIFY(MSWindowsFileTransferManager::parseLanRefPayload(payload, offer));
  QVERIFY(offer.port != 0);

  sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(offer.port);
  QVERIFY(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);

  auto openIdleSocket = [&]() -> SOCKET {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
      return INVALID_SOCKET;
    }
    const DWORD timeoutMs = 2000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&timeoutMs), sizeof(timeoutMs));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&timeoutMs), sizeof(timeoutMs));
    if (connect(s, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0) {
      closesocket(s);
      return INVALID_SOCKET;
    }
    return s;
  };

  WSADATA wsaData = {};
  QCOMPARE(WSAStartup(MAKEWORD(2, 2), &wsaData), 0);

  // Occupy both per-IP slots from 127.0.0.1 with idle Slowloris sockets
  SOCKET s1 = openIdleSocket();
  SOCKET s2 = openIdleSocket();
  QVERIFY(s1 != INVALID_SOCKET);
  QVERIFY(s2 != INVALID_SOCKET);
  Sleep(150);

  // A 3rd concurrent connection from the same IP must be rejected/closed immediately
  SOCKET s3 = openIdleSocket();
  if (s3 != INVALID_SOCKET) {
    char ch = 0;
    const int n = recv(s3, &ch, 1, 0);
    QVERIFY(n <= 0);
    closesocket(s3);
  }

  // shutdown() while idle workers are blocked in TLS handshake must wake & join them promptly without UAF
  const auto stopStart = std::chrono::steady_clock::now();
  mgr.shutdown();
  const auto elapsedMs =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - stopStart).count();
  QVERIFY(elapsedMs < 2000);
  QVERIFY(!mgr.isTlsServerRunning());

  closesocket(s1);
  closesocket(s2);
  WSACleanup();
  mgr.setInlineThresholdOverrideForTests(0);
  mgr.setIncludeLoopbackForTests(false);
}

QTEST_MAIN(MSWindowsClipboardTests)
