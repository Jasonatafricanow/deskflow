/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-FileCopyrightText: (C) 2012 - 2016 Synergy App Ltd
 * SPDX-FileCopyrightText: (C) 2002 Chris Schoeneman
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#include "platform/MSWindowsClipboard.h"

#include "base/Log.h"
#include "platform/MSWindowsClipboardBitmapConverter.h"
#include "platform/MSWindowsClipboardFacade.h"
#include "platform/MSWindowsClipboardHTMLConverter.h"
#include "platform/MSWindowsClipboardPNGConverter.h"
#include "platform/MSWindowsClipboardUTF16Converter.h"
#include "platform/MSWindowsFileTransferManager.h"

//
// MSWindowsClipboard
//

UINT MSWindowsClipboard::s_ownershipFormat = 0;

MSWindowsClipboard::MSWindowsClipboard(HWND window)
    : m_window(window),
      m_time(0),
      m_facade(new MSWindowsClipboardFacade()),
      m_deleteFacade(true)
{
  // add converters, most desired first
  m_converters.push_back(new MSWindowsClipboardUTF16Converter);
  m_converters.push_back(new MSWindowsClipboardPNGConverter);
  m_converters.push_back(new MSWindowsClipboardBitmapConverter);
  m_converters.push_back(new MSWindowsClipboardHTMLConverter);
}

MSWindowsClipboard::~MSWindowsClipboard()
{
  clearConverters();

  // dependency injection causes confusion over ownership, so we need
  // logic to decide whether or not we delete the facade. there must
  // be a more elegant way of doing this.
  if (m_deleteFacade)
    delete m_facade;
}

void MSWindowsClipboard::setFacade(IMSWindowsClipboardFacade &facade)
{
  delete m_facade;
  m_facade = &facade;
  m_deleteFacade = false;
}

void MSWindowsClipboard::setDelayedPngTarget(std::string *target)
{
  m_delayedPngTarget = target;
}

bool MSWindowsClipboard::emptyUnowned()
{
  LOG_DEBUG("empty clipboard");

  MSWindowsFileTransferManager::instance().clearOutgoingOffers();

  // empty the clipboard (and take ownership)
  if (!EmptyClipboard()) {
    // unable to cause this in integ tests, but this error has never
    // actually been reported by users.
    LOG_WARN("failed to grab clipboard");
    return false;
  }

  return true;
}

bool MSWindowsClipboard::empty()
{
  if (!emptyUnowned()) {
    return false;
  }

  // mark clipboard as being owned by deskflow
  HGLOBAL data = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, 1);
  if (nullptr == SetClipboardData(getOwnershipFormat(), data)) {
    LOG_WARN("failed to set clipboard data");
    GlobalFree(data);
    return false;
  }

  return true;
}

void MSWindowsClipboard::add(Format format, const std::string &data)
{
  // exit early if there is no data to prevent spurious "failed to convert clipboard data" errors
  if (data.empty()) {
    LOG_DEBUG("not adding 0 bytes to clipboard format: %d", format);
    return;
  }
  if (format == Format::FileList) {
    if (MSWindowsFileTransferManager::isInlinePayload(data)) {
      std::vector<std::wstring> topPaths;
      if (MSWindowsFileTransferManager::instance().extractInlinePayload(data, topPaths) && !topPaths.empty()) {
        HANDLE dropHandle = MSWindowsFileTransferManager::createDropFilesHandle(topPaths);
        if (dropHandle != nullptr) {
          m_facade->write(dropHandle, CF_HDROP);
          HANDLE effectHandle = MSWindowsFileTransferManager::createDropEffectHandle(1);
          if (effectHandle != nullptr) {
            m_facade->write(effectHandle, MSWindowsFileTransferManager::getPreferredDropEffectFormat());
          }
        }
      }
    }
    return;
  }
  bool isSucceeded = false;
  // convert data to win32 form
  for (ConverterList::const_iterator index = m_converters.begin(); index != m_converters.end(); ++index) {
    IMSWindowsClipboardConverter *converter = *index;

    // skip converters for other formats
    if (converter->getFormat() == format) {
      HANDLE win32Data = converter->fromIClipboard(data);
      if (win32Data != nullptr) {
        LOG_DEBUG("add %d bytes to clipboard format: %d", data.size(), format);
        m_facade->write(win32Data, converter->getWin32Format());
        if (format == Format::PNG) {
          if (m_delayedPngTarget != nullptr && m_window != nullptr) {
            *m_delayedPngTarget = data;
            // Register delayed rendering so legacy apps requesting CF_DIB decode on demand
            SetClipboardData(CF_DIB, nullptr);
          } else if (!IsClipboardFormatAvailable(CF_DIB)) {
            HANDLE dibData = MSWindowsClipboardPNGConverter::pngToDibHandle(data);
            if (dibData != nullptr) {
              m_facade->write(dibData, CF_DIB);
            }
          }
        }
        isSucceeded = true;
        break;
      } else {
        LOG_DEBUG("failed to convert clipboard data to platform format");
      }
    }
  }

  if (!isSucceeded) {
    LOG_DEBUG("missed clipboard data convert for format: %d", format);
  }
}

bool MSWindowsClipboard::open(Time time) const
{
  LOG_DEBUG("open clipboard");

  // The clipboard is a global mutex on Windows. We aren't always going to
  // get the lock on the first try, so try a few times before giving up.
  // Based on Chromium's ScopedClipboard::Acquire() retry loop.
  static const int kMaxRetries = 5;
  static const int kRetryDelayMs = 5;

  for (int i = 0; i < kMaxRetries; ++i) {
    if (OpenClipboard(m_window)) {
      std::scoped_lock lock{m_mutex};
      m_time = time;
      return true;
    }

    if (i < kMaxRetries - 1) {
      LOG_DEBUG("failed to open clipboard (attempt %d/%d, error=%d), retrying", i + 1, kMaxRetries, GetLastError());
      Sleep(kRetryDelayMs);
    }
  }

  LOG_WARN("failed to open clipboard after %d attempts: %d", kMaxRetries, GetLastError());
  return false;
}

void MSWindowsClipboard::close() const
{
  LOG_DEBUG("close clipboard");
  CloseClipboard();
}

IClipboard::Time MSWindowsClipboard::getTime() const
{
  std::scoped_lock lock{m_mutex};
  return m_time;
}

bool MSWindowsClipboard::has(Format format) const
{
  if (format == Format::FileList) {
    return IsClipboardFormatAvailable(CF_HDROP) != 0;
  }
  if (format == Format::PNG) {
    return IsClipboardFormatAvailable(MSWindowsClipboardPNGConverter::getWin32PngFormat()) ||
           IsClipboardFormatAvailable(CF_DIB);
  }
  if (format == Format::Bitmap && has(Format::PNG)) {
    // Prefer compact PNG transfer over raw uncompressed 32-bit DIB
    return false;
  }

  for (ConverterList::const_iterator index = m_converters.begin(); index != m_converters.end(); ++index) {
    IMSWindowsClipboardConverter *converter = *index;
    if (converter->getFormat() == format) {
      if (IsClipboardFormatAvailable(converter->getWin32Format())) {
        return true;
      }
    }
  }
  return false;
}

std::string MSWindowsClipboard::get(Format format) const
{
  if (format == Format::FileList) {
    if (IsClipboardFormatAvailable(CF_HDROP)) {
      HANDLE hDrop = GetClipboardData(CF_HDROP);
      if (hDrop != nullptr) {
        return MSWindowsFileTransferManager::instance().serializeFromHDrop(hDrop);
      }
    }
    return std::string();
  }
  if (format == Format::PNG) {
    const UINT pngFormat = MSWindowsClipboardPNGConverter::getWin32PngFormat();
    if (IsClipboardFormatAvailable(pngFormat)) {
      HANDLE win32Data = GetClipboardData(pngFormat);
      if (win32Data != nullptr) {
        MSWindowsClipboardPNGConverter converter;
        std::string png = converter.toIClipboard(win32Data);
        if (!png.empty()) {
          return png;
        }
      }
    }
    if (IsClipboardFormatAvailable(CF_DIB)) {
      HANDLE dibData = GetClipboardData(CF_DIB);
      if (dibData != nullptr) {
        return MSWindowsClipboardPNGConverter::dibHandleToPng(dibData);
      }
    }
    return std::string();
  }
  // find the converter for the first clipboard format we can handle
  IMSWindowsClipboardConverter *converter = nullptr;
  for (ConverterList::const_iterator index = m_converters.begin(); index != m_converters.end(); ++index) {

    converter = *index;
    if (converter->getFormat() == format) {
      break;
    }
    converter = nullptr;
  }

  // if no converter then we don't recognize any formats
  if (converter == nullptr) {
    LOG_WARN("no converter for format %d", format);
    return std::string();
  }

  // get a handle to the clipboard data
  HANDLE win32Data = GetClipboardData(converter->getWin32Format());
  if (win32Data == nullptr) {
    // nb: can't cause this using integ tests; this is only caused when
    // the selected converter returns an invalid format -- which you
    // cannot cause using public functions.
    return std::string();
  }

  // convert
  return converter->toIClipboard(win32Data);
}

void MSWindowsClipboard::clearConverters()
{
  for (ConverterList::iterator index = m_converters.begin(); index != m_converters.end(); ++index) {
    delete *index;
  }
  m_converters.clear();
}

bool MSWindowsClipboard::isOwnedByDeskflow()
{
  // create ownership format if we haven't yet
  if (s_ownershipFormat == 0) {
    s_ownershipFormat = RegisterClipboardFormat(TEXT("Deskflow Ownership"));
  }
  return (IsClipboardFormatAvailable(getOwnershipFormat()) != 0);
}

UINT MSWindowsClipboard::getOwnershipFormat()
{
  // create ownership format if we haven't yet
  if (s_ownershipFormat == 0) {
    s_ownershipFormat = RegisterClipboardFormat(TEXT("Deskflow Ownership"));
  }

  // return the format
  return s_ownershipFormat;
}
