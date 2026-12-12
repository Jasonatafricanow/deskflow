/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include "platform/MSWindowsClipboard.h"

#include <string>
#include <string_view>

//! Convert to/from Windows PNG clipboard format with fast DIB fallback/decoding
class MSWindowsClipboardPNGConverter : public IMSWindowsClipboardConverter
{
public:
  MSWindowsClipboardPNGConverter() = default;
  ~MSWindowsClipboardPNGConverter() override = default;

  // IMSWindowsClipboardConverter overrides
  IClipboard::Format getFormat() const override;
  UINT getWin32Format() const override;
  HANDLE fromIClipboard(const std::string &data) const override;
  std::string toIClipboard(HANDLE data) const override;

  static UINT getWin32PngFormat();
  static bool isPngData(std::string_view data);
  static size_t trimPngLength(const char *bytes, size_t maxSize);
  static std::string dibHandleToPng(HANDLE dibData);
  static HANDLE pngToDibHandle(const std::string &pngData);
};
