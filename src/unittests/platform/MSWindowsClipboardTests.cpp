/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2025 Chris Rizzitello <sithlord48@gmail.com>
 * SPDX-FileCopyrightText: (C) 2012 - 2016 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2002 Chris Schoeneman
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "MSWindowsClipboardTests.h"

#include "platform/MSWindowsClipboard.h"
#include "platform/MSWindowsClipboardBitmapConverter.h"
#include "platform/MSWindowsClipboardPNGConverter.h"

#include <QBuffer>
#include <QByteArray>
#include <QImage>
#include <QtEndian>

#include <cstring>

void MSWindowsClipboardTests::initTestCase()
{
  m_log.setFilter(LogLevel::Level::Verbose);

  MSWindowsClipboard clipboard(NULL);

  QVERIFY(clipboard.open(0));
  QVERIFY(clipboard.empty());
}

void MSWindowsClipboardTests::cleanupTestCase()
{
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

QTEST_MAIN(MSWindowsClipboardTests)
