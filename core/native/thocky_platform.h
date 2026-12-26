// Thocky cross-platform native hardware & OS shim ABI.
// Implemented by:
//   - thocky_platform_linux.c (Linux: /dev/hidraw*, /dev/uinput, evdev, /proc)
//   - thocky_platform_win.c   (Windows: Win32 HID/SetupAPI, SendInput, Raw Input, Registry Run,
//                          Start Menu COM ShellLink, named Mutex daemon lifecycle, OpenProcess)
//   - thocky_platform_stub.c  (macOS / other targets: safe stubs)
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Return codes for thocky_hid_transact
#define THOCKY_HID_ERR_TIMEOUT     (-1)
#define THOCKY_HID_ERR_DISCONNECT  (-2)
#define THOCKY_HID_ERR_TRANSIENT   (-3)
#define THOCKY_HID_ERR_UNSUPPORTED (-4)

// Return codes for thocky_vinput_type_text
#define THOCKY_VINPUT_TYPE_OK       (0)
#define THOCKY_VINPUT_TYPE_FALLBACK (1)
#define THOCKY_VINPUT_TYPE_ERR      (-1)

// Last thread-local OS error code (errno on Linux, GetLastError() on Windows).
int32_t thocky_last_error(void);

// Enumerate VIA/Vial & known-vendor HID devices (deterministically sorted).
// Writes tab-separated UTF-8 lines:
//   <path>\t<vid_hex4>\t<pid_hex4>\t<is_via:0|1>\t<accessible:0|1>\t<product_name>\n
// Returns total bytes written into out_buf (truncated cleanly on line boundaries), or -1 on error.
int64_t thocky_hid_enumerate(uint8_t *out_buf, size_t out_cap);

// Open a persistent HID handle for VIA/Vial Raw HID I/O.
// Returns opaque positive handle (> 0) on success, or 0 on error (see thocky_last_error()).
int64_t thocky_hid_open(const uint8_t *path, size_t path_len);

// Close a handle returned by thocky_hid_open. Safe to call with <= 0.
void thocky_hid_close(int64_t handle);

// Perform one 32-byte VIA/Vial request/response transaction with timeout_ms.
// Returns >= 0 (bytes copied to resp, up to 32) on success, or negative THOCKY_HID_ERR_*.
int32_t thocky_hid_transact(
    int64_t handle,
    const uint8_t *req,
    size_t req_len,
    uint8_t *resp,
    size_t resp_cap,
    uint32_t timeout_ms
);

// Host virtual keyboard + mouse (Linux /dev/uinput, Windows Win32 SendInput).
int32_t thocky_vinput_is_ready(void);
int64_t thocky_vinput_open(void);
void    thocky_vinput_close(int64_t handle);
int32_t thocky_vinput_key(int64_t handle, uint16_t evdev_code, int32_t pressed);
int32_t thocky_vinput_mouse_move(int64_t handle, int32_t dx, int32_t dy, int32_t wheel);
int32_t thocky_vinput_type_text(int64_t handle, const uint8_t *utf8, size_t utf8_len);

// Filesystem read/write permission check (access() on Linux; CreateFileW on Windows).
int32_t thocky_check_access(const uint8_t *path, size_t path_len, int32_t write);

// Check whether `pid` is a live Thocky GUI process (not `--daemon`).
int32_t thocky_is_gui_pid_alive(uint32_t pid);

// Native OS login autostart hook (HKCU\...\Run on Windows; returns -1 on Linux for XDG).
int32_t thocky_autostart_get(void);
int32_t thocky_autostart_set(int32_t enabled, const uint8_t *exe_utf8, size_t exe_len);

// Native Start Menu / desktop launcher shortcut (Windows .lnk; returns -1 on Linux for .desktop).
int32_t thocky_desktop_integrate(const uint8_t *exe_utf8, size_t exe_len);

// Detach an auto-created dedicated console window on Windows GUI launch (no-op on Unix/terminal).
void thocky_detach_console_if_owned(void);

// Native background daemon single-instance lock, live status probe, and detached spawner.
// On Linux these return -1 / 1 so Blood uses systemd --user / XDG.
// On Windows these manage a named Mutex (`Local\ThockyDaemonRunning`) and windowless CreateProcessW.
int32_t thocky_daemon_acquire_lock(void);
void    thocky_daemon_release_lock(void);
int32_t thocky_daemon_should_stop(void);
int32_t thocky_daemon_is_running(void);
int32_t thocky_daemon_start(const uint8_t *exe_utf8, size_t exe_len);
int32_t thocky_daemon_stop(void);

// OS application install/uninstall metadata (Windows Add/Remove Programs & Start Menu; -1 on Linux).
int32_t thocky_register_uninstall(const uint8_t *exe_utf8, size_t exe_len, const uint8_t *ver_utf8, size_t ver_len);
int32_t thocky_unregister_uninstall(void);

// Clean up any leftover `<exe>.old` binary from a prior self-update.
void thocky_cleanup_old_binary(void);

// Restore `<exe>.old` back to `<exe>` (for `--rollback`). Returns 0 on success, -1 on error.
int32_t thocky_rollback_binary(void);

// Single-instance GUI lock so launching twice never opens two competing HID sessions.
// Returns 1 if acquired, 0 if another Thocky GUI instance is already running.
int32_t thocky_gui_acquire_lock(void);
void    thocky_gui_release_lock(void);

// Best-effort foreground window process/app name for optional per-app layer auto-switching.
int64_t thocky_active_window_app(uint8_t *out_buf, size_t out_cap);

// Decompress XZ (LZMA2) or raw LZMA1 payload (used for Vial GET_DEFINITION).
// Returns decompressed byte count >= 0, or -1 on error.
int64_t thocky_lzma_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap);

// Zero-dependency HTTPS client + SHA-256 + atomic self-update for 1-click GitHub Releases updates.
// Only `https://` URLs are permitted.
int64_t thocky_http_get(const uint8_t *url, size_t url_len, uint8_t *out_buf, size_t out_cap);
int32_t thocky_http_download_file(const uint8_t *url, size_t url_len, const uint8_t *dest, size_t dest_len);
int32_t thocky_file_sha256(const uint8_t *path, size_t path_len, uint8_t *out_hex, size_t out_cap);
int32_t thocky_apply_self_update(const uint8_t *staged_path, size_t staged_len, int32_t relaunch_gui);

// Non-blocking background HTTPS workers so GUI update checks & downloads never freeze the UI thread.
// Poll return values:
//   get_poll: -2 = still running, -1 = failed, >= 0 = bytes written to out_buf (task freed)
//   dl_poll:  -2 = still running, -1 = failed,  0 = complete (task freed)
int64_t thocky_http_get_async_start(const uint8_t *url, size_t url_len, size_t max_bytes);
int64_t thocky_http_get_async_poll(int64_t task, uint8_t *out_buf, size_t out_cap);
void    thocky_http_get_async_cancel(int64_t task);
int64_t thocky_http_dl_async_start(const uint8_t *url, size_t url_len, const uint8_t *dest, size_t dest_len);
int32_t thocky_http_dl_async_poll(int64_t task);

// Offline USB HID keyboard/wheel monitor (Linux evdev /dev/input/by-id/*; Windows Raw Input).
// thocky_evdev_enumerate writes tab-separated lines:
//   <by_id_path>\t<path>\t<readable:0|1>\t<name>\n
int64_t thocky_evdev_enumerate(uint8_t *out_buf, size_t out_cap);
int64_t thocky_evdev_open(const uint8_t *path, size_t path_len);
void    thocky_evdev_close(int64_t handle);
int32_t thocky_evdev_poll_read(int64_t handle, uint8_t *out_frames, size_t out_cap);

#ifdef __cplusplus
}
#endif
