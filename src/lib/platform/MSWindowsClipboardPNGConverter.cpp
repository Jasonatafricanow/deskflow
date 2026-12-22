/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "platform/MSWindowsClipboardPNGConverter.h"

#include "base/Log.h"
#include "platform/MSWindowsClipboardBitmapConverter.h"

#include <QBuffer>
#include <QByteArray>
#include <QImage>
#include <QImageReader>
#include <QSize>
#include <QtEndian>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <utility>

namespace {

constexpr unsigned char kPngSignature[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
constexpr int kMaxImageDimension = 16384;
constexpr uint64_t kMaxDecodedImageBytes = 128ULL * 1024 * 1024;
// Qt6 maps PNG quality to zlib level via ((100 - quality) * 9) / 91.
// quality=90 yields 90/91 == 0 (uncompressed!), whereas quality=80 yields
// 180/91 == 1 (Z_BEST_SPEED), shrinking 30 MB screenshots to ~1-2 MB quickly.
constexpr int kFastPngQuality = 80;

bool isValidImageDimensions(int width, int height)
{
  if (width <= 0 || height <= 0 || width > kMaxImageDimension || height > kMaxImageDimension) {
    return false;
  }
  const uint64_t decodedBytes = static_cast<uint64_t>(width) * static_cast<uint64_t>(height) * 4ULL;
  return decodedBytes <= kMaxDecodedImageBytes;
}

bool isSafeFallbackDib(const uint8_t *raw, size_t rawSize)
{
  if (raw == nullptr || rawSize < sizeof(BITMAPINFOHEADER)) {
    return false;
  }

  BITMAPINFOHEADER header{};
  std::memcpy(&header, raw, sizeof(header));
  if (header.biSize < sizeof(BITMAPINFOHEADER) || header.biSize > rawSize) {
    return false;
  }
  if (header.biPlanes != 1 || header.biWidth <= 0 || header.biHeight == 0) {
    return false;
  }

  const int64_t width64 = static_cast<int64_t>(header.biWidth);
  const int64_t height64 = std::abs(static_cast<int64_t>(header.biHeight));
  if (width64 > kMaxImageDimension || height64 <= 0 || height64 > kMaxImageDimension) {
    return false;
  }
  if (!isValidImageDimensions(static_cast<int>(width64), static_cast<int>(height64))) {
    return false;
  }

  const uint16_t bpp = header.biBitCount;
  if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) {
    return false;
  }

  const DWORD comp = header.biCompression;
  if (comp != BI_RGB && comp != BI_BITFIELDS && comp != BI_RLE8 && comp != BI_RLE4) {
    return false;
  }
  if (comp == BI_BITFIELDS && bpp != 16 && bpp != 32) {
    return false;
  }
  if (comp == BI_RLE8 && bpp != 8) {
    return false;
  }
  if (comp == BI_RLE4 && bpp != 4) {
    return false;
  }

  uint64_t pixelOffset = header.biSize;
  if (bpp >= 16) {
    if (comp == BI_BITFIELDS && (bpp == 16 || bpp == 32)) {
      pixelOffset += 3ULL * sizeof(DWORD);
    }
  } else {
    const uint64_t maxColors = 1ULL << bpp;
    if (header.biClrUsed > maxColors) {
      return false;
    }
    const uint64_t colorCount = (header.biClrUsed != 0) ? static_cast<uint64_t>(header.biClrUsed) : maxColors;
    pixelOffset += colorCount * sizeof(RGBQUAD);
  }
  if (pixelOffset > rawSize) {
    return false;
  }

  if (comp == BI_RGB || comp == BI_BITFIELDS) {
    const uint64_t bitsPerRow = static_cast<uint64_t>(width64) * static_cast<uint64_t>(bpp);
    const uint64_t rowBytes = ((bitsPerRow + 31ULL) / 32ULL) * 4ULL;
    const uint64_t requiredPixelBytes = rowBytes * static_cast<uint64_t>(height64);
    if (requiredPixelBytes > static_cast<uint64_t>(rawSize) - pixelOffset) {
      return false;
    }
  }

  return true;
}

bool tryCopyStandardDibToImage(const uint8_t *raw, size_t rawSize, QImage &outImage)
{
  if (raw == nullptr || rawSize < sizeof(BITMAPINFOHEADER)) {
    return false;
  }

  BITMAPINFOHEADER header{};
  std::memcpy(&header, raw, sizeof(header));
  if (header.biSize < sizeof(BITMAPINFOHEADER) || header.biWidth <= 0 || header.biHeight == 0 || header.biPlanes != 1) {
    return false;
  }

  const int width = static_cast<int>(header.biWidth);
  const int64_t height64 = std::abs(static_cast<int64_t>(header.biHeight));
  if (width > kMaxImageDimension || height64 <= 0 || height64 > kMaxImageDimension) {
    return false;
  }
  const int height = static_cast<int>(height64);
  if (!isValidImageDimensions(width, height)) {
    return false;
  }
  const bool topDown = (header.biHeight < 0);

  size_t pixelOffset = header.biSize;
  if (header.biBitCount == 32 && header.biCompression == BI_BITFIELDS) {
    // BI_BITFIELDS stores three 32-bit RGB masks right after a 40-byte BITMAPINFOHEADER,
    // or inside BITMAPV4HEADER/BITMAPV5HEADER starting at offset 40.
    constexpr size_t maskOffset = sizeof(BITMAPINFOHEADER);
    if (rawSize < maskOffset + 3 * sizeof(DWORD)) {
      return false;
    }
    DWORD masks[3]{};
    std::memcpy(masks, raw + maskOffset, sizeof(masks));
    if (masks[0] != 0x00FF0000u || masks[1] != 0x0000FF00u || masks[2] != 0x000000FFu) {
      return false;
    }
    if (header.biSize == sizeof(BITMAPINFOHEADER)) {
      pixelOffset += 3 * sizeof(DWORD);
    }
  } else if (header.biCompression != BI_RGB || (header.biBitCount != 32 && header.biBitCount != 24)) {
    return false;
  }

  if (pixelOffset > rawSize) {
    return false;
  }

  const uint8_t *srcPixels = raw + pixelOffset;
  const size_t availBytes = rawSize - pixelOffset;
  QImage image(width, height, QImage::Format_RGB32);
  if (image.isNull()) {
    return false;
  }

  if (header.biBitCount == 32) {
    const size_t srcStride = static_cast<size_t>(width) * 4;
    if (srcStride > availBytes / static_cast<size_t>(height)) {
      return false;
    }
    for (int y = 0; y < height; ++y) {
      const int srcRow = topDown ? y : (height - 1 - y);
      std::memcpy(image.scanLine(y), srcPixels + static_cast<size_t>(srcRow) * srcStride, srcStride);
    }
  } else {
    const size_t srcStride = ((static_cast<size_t>(width) * 3 + 3) / 4) * 4;
    if (srcStride > availBytes / static_cast<size_t>(height)) {
      return false;
    }
    for (int y = 0; y < height; ++y) {
      const int srcRow = topDown ? y : (height - 1 - y);
      const uint8_t *rowIn = srcPixels + static_cast<size_t>(srcRow) * srcStride;
      auto *rowOut = reinterpret_cast<QRgb *>(image.scanLine(y));
      for (int x = 0; x < width; ++x) {
        rowOut[x] = qRgb(rowIn[x * 3 + 2], rowIn[x * 3 + 1], rowIn[x * 3]);
      }
    }
  }

  outImage = std::move(image);
  return true;
}

} // namespace

IClipboard::Format MSWindowsClipboardPNGConverter::getFormat() const
{
  return IClipboard::Format::PNG;
}

UINT MSWindowsClipboardPNGConverter::getWin32Format() const
{
  return getWin32PngFormat();
}

UINT MSWindowsClipboardPNGConverter::getWin32PngFormat()
{
  static UINT s_format = 0;
  if (s_format == 0) {
    s_format = RegisterClipboardFormatW(L"PNG");
  }
  return s_format;
}

bool MSWindowsClipboardPNGConverter::isPngData(std::string_view data)
{
  return data.size() >= sizeof(kPngSignature) && std::memcmp(data.data(), kPngSignature, sizeof(kPngSignature)) == 0;
}

size_t MSWindowsClipboardPNGConverter::trimPngLength(const char *bytes, size_t maxSize)
{
  if (bytes == nullptr || maxSize < sizeof(kPngSignature) ||
      std::memcmp(bytes, kPngSignature, sizeof(kPngSignature)) != 0) {
    return maxSize;
  }

  size_t offset = sizeof(kPngSignature);
  while (offset <= maxSize && (maxSize - offset) >= 12) {
    const uint32_t chunkLen = qFromBigEndian<quint32>(reinterpret_cast<const uchar *>(bytes + offset));
    const char *chunkType = bytes + offset + 4;
    if (static_cast<size_t>(chunkLen) > (maxSize - offset - 12)) {
      break;
    }
    const size_t nextOffset = offset + 12 + static_cast<size_t>(chunkLen);
    if (std::memcmp(chunkType, "IEND", 4) == 0) {
      return nextOffset;
    }
    offset = nextOffset;
  }
  return maxSize;
}

HANDLE MSWindowsClipboardPNGConverter::fromIClipboard(const std::string &data) const
{
  if (!isPngData(data)) {
    return nullptr;
  }

  HGLOBAL gData = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, data.size());
  if (gData != nullptr) {
    void *dst = GlobalLock(gData);
    if (dst != nullptr) {
      std::memcpy(dst, data.data(), data.size());
      GlobalUnlock(gData);
    } else {
      GlobalFree(gData);
      gData = nullptr;
    }
  }
  return gData;
}

std::string MSWindowsClipboardPNGConverter::toIClipboard(HANDLE data) const
{
  const void *src = GlobalLock(data);
  if (src == nullptr) {
    return {};
  }

  const size_t rawSize = GlobalSize(data);
  const auto *bytes = static_cast<const char *>(src);
  std::string png;
  if (isPngData(std::string_view(bytes, rawSize))) {
    const size_t trimmedSize = trimPngLength(bytes, rawSize);
    png.assign(bytes, trimmedSize);
    LOG_INFO("clipboard PNG passthrough: %zu bytes", trimmedSize);
  } else {
    LOG_WARN("clipboard PNG format does not contain a valid PNG signature");
  }

  GlobalUnlock(data);
  return png;
}

std::string MSWindowsClipboardPNGConverter::dibHandleToPng(HANDLE dibData)
{
  if (dibData == nullptr) {
    return {};
  }

  QImage image;
  size_t rawDibSize = 0;
  bool allowFallback = false;
  if (const void *locked = GlobalLock(dibData); locked != nullptr) {
    rawDibSize = GlobalSize(dibData);
    const auto *rawBytes = static_cast<const uint8_t *>(locked);
    if (!tryCopyStandardDibToImage(rawBytes, rawDibSize, image)) {
      allowFallback = isSafeFallbackDib(rawBytes, rawDibSize);
    }
    GlobalUnlock(dibData);
  }

  if (image.isNull()) {
    if (!allowFallback) {
      LOG_WARN("rejected malformed or oversized clipboard CF_DIB (%zu bytes)", rawDibSize);
      return {};
    }
    MSWindowsClipboardBitmapConverter bitmapConverter;
    const std::string dib = bitmapConverter.toIClipboard(dibData);
    rawDibSize = dib.size();
    if (!tryCopyStandardDibToImage(reinterpret_cast<const uint8_t *>(dib.data()), dib.size(), image)) {
      return {};
    }
  }

  QByteArray pngBytes;
  QBuffer buffer(&pngBytes);
  if (!buffer.open(QIODevice::WriteOnly) || !image.save(&buffer, "PNG", kFastPngQuality)) {
    LOG_WARN("failed to encode clipboard DIB to PNG");
    return {};
  }

  std::string result(pngBytes.constData(), static_cast<size_t>(pngBytes.size()));
  LOG_INFO("clipboard DIB encoded to PNG: %zu -> %zu bytes", rawDibSize, result.size());
  return result;
}

HANDLE MSWindowsClipboardPNGConverter::pngToDibHandle(const std::string &pngData)
{
  if (!isPngData(pngData) || pngData.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return nullptr;
  }

  QByteArray rawBytes = QByteArray::fromRawData(pngData.data(), static_cast<qsizetype>(pngData.size()));
  QBuffer buffer(&rawBytes);
  if (!buffer.open(QIODevice::ReadOnly)) {
    return nullptr;
  }

  QImageReader reader(&buffer, "PNG");
  const QSize declaredSize = reader.size();
  if (!declaredSize.isValid() || !isValidImageDimensions(declaredSize.width(), declaredSize.height())) {
    LOG_WARN(
        "rejected clipboard PNG with invalid or excessive dimensions (%dx%d)", declaredSize.width(),
        declaredSize.height()
    );
    return nullptr;
  }

  const QImage decoded = reader.read();
  if (decoded.isNull()) {
    LOG_WARN("failed to decode clipboard PNG to DIB");
    return nullptr;
  }

  const int width = decoded.width();
  const int height = decoded.height();
  if (!isValidImageDimensions(width, height)) {
    return nullptr;
  }

  const QImage converted = decoded.hasAlphaChannel() ? decoded.convertToFormat(QImage::Format_ARGB32)
                                                     : decoded.convertToFormat(QImage::Format_RGB32);
  if (converted.isNull()) {
    return nullptr;
  }

  const size_t rowBytes = static_cast<size_t>(width) * 4;
  const size_t pixelBytes = rowBytes * static_cast<size_t>(height);
  const size_t totalBytes = sizeof(BITMAPINFOHEADER) + pixelBytes;

  HGLOBAL gData = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, totalBytes);
  if (gData == nullptr) {
    return nullptr;
  }

  auto *dst = static_cast<uint8_t *>(GlobalLock(gData));
  if (dst == nullptr) {
    GlobalFree(gData);
    return nullptr;
  }

  BITMAPINFOHEADER info{};
  info.biSize = sizeof(BITMAPINFOHEADER);
  info.biWidth = width;
  info.biHeight = height; // bottom-up canonical BI_RGB DIB
  info.biPlanes = 1;
  info.biBitCount = 32;
  info.biCompression = BI_RGB;
  info.biSizeImage = static_cast<DWORD>(pixelBytes);
  info.biXPelsPerMeter = 1000;
  info.biYPelsPerMeter = 1000;
  std::memcpy(dst, &info, sizeof(info));

  uint8_t *dstPixels = dst + sizeof(info);
  for (int y = 0; y < height; ++y) {
    const uchar *srcLine = converted.constScanLine(height - 1 - y);
    std::memcpy(dstPixels + static_cast<size_t>(y) * rowBytes, srcLine, rowBytes);
  }

  GlobalUnlock(gData);
  return gData;
}
