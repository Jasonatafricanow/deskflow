/*
 * Deskflow -- mouse and keyboard sharing utility
 * SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
 * SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
 */

#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

//! Hybrid Windows file transfer manager for Deskflow clipboard sharing.
/*!
Files/folders with total size <= inline threshold (default 50 MiB) are packed
inline inside IClipboard::Format::FileList and carried over Deskflow's TLS
control channel.

Files/folders larger than the inline threshold are registered on an ephemeral
local TLS 1.3 LAN server (in-memory P-256 ECDSA certificate + 256-bit random
token) and advertised as a tiny (~300-byte) LAN reference over Deskflow's
encrypted control channel. The receiver registers Windows delayed rendering
(CF_HDROP = nullptr) on a dedicated background clipboard-owner window thread
so mouse/keyboard hooks are never blocked and zero bytes move over the LAN
until the user actually presses Ctrl+V.
*/
class MSWindowsFileTransferManager
{
public:
  static constexpr uint64_t kDefaultInlineThresholdBytes = 50ULL * 1024 * 1024;
  static constexpr uint64_t kMaxInlinePayloadBytes = 54ULL * 1024 * 1024;
  static constexpr uint64_t kMaxLanTransferBytes = 4ULL * 1024 * 1024 * 1024;
  static constexpr uint64_t kMinFreeDiskReserveBytes = 512ULL * 1024 * 1024;
  static constexpr uint32_t kMaxEntryCount = 10000;
  static constexpr size_t kStreamChunkBytes = 256 * 1024;

  struct LanOffer
  {
    uint16_t port = 0;
    std::array<uint8_t, 32> token = {};
    std::array<uint8_t, 32> certSha256 = {};
    uint64_t totalBytes = 0;
    std::vector<std::string> hosts;
    std::vector<std::string> topLevelNames;
  };

  static MSWindowsFileTransferManager &instance();

  //! Shut down background threads and TLS server cleanly before process exit.
  void shutdown();

  //! Update effective inline threshold based on Deskflow's negotiated clipboard size limit (in KB).
  void setMaxClipboardSizeKB(size_t maxClipboardSizeKB);

  //! Override inline threshold (primarily for unit tests). Pass 0 to restore default.
  void setInlineThresholdOverrideForTests(uint64_t thresholdBytes);

  //! Override maximum LAN transfer size cap (primarily for unit tests). Pass 0 to restore default.
  void setMaxLanTransferBytesForTests(uint64_t maxBytes);

  //! Override staging root directory (primarily for unit tests). Pass empty path to restore default.
  void setStagingRootForTests(const std::filesystem::path &root);

  //! Include 127.0.0.1 in advertised LAN candidate hosts (primarily for unit tests).
  void setIncludeLoopbackForTests(bool enable);

  //! Get the current effective inline threshold in bytes.
  uint64_t effectiveInlineThresholdBytes() const;

  //! Get the current effective LAN transfer byte cap.
  uint64_t effectiveMaxLanTransferBytes() const;

  //! Build a DFIL v1 payload (inline or LAN reference) from a Windows CF_HDROP handle.
  std::string serializeFromHDrop(HANDLE hDrop);

  //! Build a DFIL v1 payload (inline or LAN reference) from explicit local paths (revokes prior outgoing offers).
  std::string serializeFromPaths(const std::vector<std::wstring> &paths);

  //! Publish outgoing files (revoking prior outgoing offers) and build a DFIL v1 payload.
  std::string publishOutgoingFiles(const std::vector<std::wstring> &paths);

  //! Revoke all active outgoing LAN offers and stop the ephemeral LAN TLS listener.
  void clearOutgoingOffers();

  //! Return true if any unexpired outgoing LAN offers are currently active.
  bool hasActiveOutgoingOffers() const;

  //! Return true if the ephemeral LAN TLS server is currently listening.
  bool isTlsServerRunning() const;

  //! Check whether a DFIL payload is a LAN reference (Mode 2).
  static bool isLanRefPayload(const std::string &payload);

  //! Check whether a DFIL payload is an inline bundle (Mode 1).
  static bool isInlinePayload(const std::string &payload);

  //! Materialize an inline DFIL payload into the staging directory and return top-level paths.
  bool extractInlinePayload(const std::string &payload, std::vector<std::wstring> &outTopLevelPaths);

  //! Parse a LAN reference DFIL payload into a structured LanOffer.
  static bool parseLanRefPayload(const std::string &payload, LanOffer &outOffer);

  //! Pull a LAN offer directly from the sender over TLS into the staging directory.
  bool pullLanOfferToStaging(
      const LanOffer &offer, std::vector<std::wstring> &outTopLevelPaths, const std::atomic<bool> *cancelFlag = nullptr
  );

  //! Stage a LAN offer on the dedicated delayed-rendering clipboard window thread (non-blocking).
  bool stageDelayedLanOffer(const std::string &payload, const std::string &optionalUtf8Text = {});

  //! Cancel any pending or in-flight delayed LAN offer before overwriting clipboard with non-LAN data.
  void cancelPendingLanOffer();

  //! Validate and normalize a wire relative path (rejects traversal, drive letters, reserved names).
  static bool sanitizeRelativePath(const std::string &utf8RelPath, std::wstring &outSafeRelative);

  //! Build a Win32 CF_HDROP HGLOBAL from absolute UTF-16 paths.
  static HANDLE createDropFilesHandle(const std::vector<std::wstring> &paths);

  //! Build a Win32 Preferred DropEffect HGLOBAL (DROPEFFECT_COPY = 1).
  static HANDLE createDropEffectHandle(DWORD effect = 1);

  //! Registered clipboard format ID for "Preferred DropEffect".
  static UINT getPreferredDropEffectFormat();

  //! Extract UTF-16 paths from a Win32 CF_HDROP handle.
  static std::vector<std::wstring> readPathsFromHDrop(HANDLE hDrop);

private:
  struct StagedEntry
  {
    bool isDir = false;
    std::string relPathUtf8;
    std::wstring sourcePath;
    std::wstring sourceRoot;
    uint64_t fileSize = 0;
  };

  struct ServerWorker
  {
    std::thread thread;
    std::atomic<bool> finished{false};
  };

  struct OutgoingOffer
  {
    std::array<uint8_t, 32> token = {};
    std::vector<std::string> topLevelNames;
    std::vector<StagedEntry> entries;
    uint64_t totalBytes = 0;
    std::chrono::steady_clock::time_point createdAt;
  };

  struct PendingDelayedOffer
  {
    uint64_t generation = 0;
    LanOffer offer;
    std::string optionalUtf8Text;
  };

  MSWindowsFileTransferManager() = default;
  ~MSWindowsFileTransferManager();
  MSWindowsFileTransferManager(const MSWindowsFileTransferManager &) = delete;
  MSWindowsFileTransferManager &operator=(const MSWindowsFileTransferManager &) = delete;

  bool ensureWinsockInitialized();
  bool ensureTlsServerRunning(uint16_t &outPort, std::array<uint8_t, 32> &outCertSha256);
  void stopTlsServer();
  void stopTlsServerLocked();
  void pruneFinishedWorkers();
  void serverAcceptLoop();
  void handleIncomingClient(uintptr_t clientSockHandle, uint32_t peerIp);

  bool ensureClipWindowThreadRunning();
  void clipWindowThreadMain(std::promise<HWND> *readyPromise);
  static LRESULT CALLBACK clipWindowProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
  void handleStageOfferMessage(uint64_t generation);
  void handleRenderHDrop();
  bool pullLanOfferInternal(
      const LanOffer &offer, std::vector<std::wstring> &outTopLevelPaths, const std::function<bool()> &shouldCancel
  );

  std::filesystem::path resolveStagingRoot();
  std::filesystem::path createTransferDirectory();
  void cleanupOldTransfers(const std::filesystem::path &root, bool removeAll);

  std::vector<std::string> collectLocalCandidateHosts() const;
  std::vector<std::string> prioritizeCandidateHosts(const std::vector<std::string> &hosts) const;

  static std::string wideToUtf8(const std::wstring &wide);
  static std::wstring utf8ToWide(const std::string &utf8);

private:
  mutable std::mutex m_configMutex;
  size_t m_maxClipboardSizeKB = 64 * 1024;
  uint64_t m_inlineThresholdOverride = 0;
  uint64_t m_maxLanTransferBytesOverride = 0;
  std::filesystem::path m_stagingRootOverride;
  bool m_includeLoopbackForTests = false;
  bool m_cleanedStartup = false;

  // Winsock init state
  std::mutex m_wsaMutex;
  bool m_wsaInitialized = false;

  // Ephemeral TLS 1.3 LAN server state
  std::mutex m_serverLifecycleMutex;
  mutable std::mutex m_serverMutex;
  void *m_sslServerCtx = nullptr; // SSL_CTX*
  uintptr_t m_listenSocket = static_cast<uintptr_t>(~0ULL);
  uint16_t m_serverPort = 0;
  std::array<uint8_t, 32> m_serverCertSha256 = {};
  std::atomic<bool> m_serverStop{false};
  std::thread m_serverThread;
  std::atomic<int> m_activeServerWorkers{0};
  std::mutex m_workersMutex;
  std::vector<std::unique_ptr<ServerWorker>> m_serverWorkers;
  std::mutex m_activeSocketsMutex;
  std::set<uintptr_t> m_activeClientSockets;
  std::unordered_map<uint32_t, int> m_activeConnectionsPerIp;

  // Active outgoing >50 MiB offers (latest offer only, 30-min TTL)
  mutable std::mutex m_offersMutex;
  std::deque<OutgoingOffer> m_outgoingOffers;

  // Dedicated background clipboard-owner window thread for delayed CF_HDROP
  std::mutex m_clipThreadMutex;
  std::thread m_clipThread;
  HWND m_clipWindow = nullptr;
  std::atomic<uint64_t> m_offerGeneration{0};
  std::atomic<bool> m_cancelPull{false};
  std::mutex m_pendingOfferMutex;
  PendingDelayedOffer m_pendingOffer;
  bool m_hasPendingOffer = false;
};
