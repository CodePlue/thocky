// Fallback native platform stub for non-Linux / non-Windows targets (e.g. macOS).
#include "thocky_platform.h"
#include "thocky_lzma.h"

int32_t thocky_last_error(void) { return 0; }

int64_t thocky_hid_enumerate(uint8_t *out_buf, size_t out_cap) {
    (void)out_buf; (void)out_cap;
    return 0;
}

int64_t thocky_hid_open(const uint8_t *path, size_t path_len) {
    (void)path; (void)path_len;
    return 0;
}

void thocky_hid_close(int64_t handle) { (void)handle; }

int32_t thocky_hid_transact(
    int64_t handle,
    const uint8_t *req, size_t req_len,
    uint8_t *resp, size_t resp_cap,
    uint32_t timeout_ms
) {
    (void)handle; (void)req; (void)req_len; (void)resp; (void)resp_cap; (void)timeout_ms;
    return THOCKY_HID_ERR_UNSUPPORTED;
}

int32_t thocky_vinput_is_ready(void) { return 0; }
int64_t thocky_vinput_open(void) { return 0; }
void    thocky_vinput_close(int64_t handle) { (void)handle; }

int32_t thocky_vinput_key(int64_t handle, uint16_t evdev_code, int32_t pressed) {
    (void)handle; (void)evdev_code; (void)pressed;
    return -1;
}

int32_t thocky_vinput_mouse_move(int64_t handle, int32_t dx, int32_t dy, int32_t wheel) {
    (void)handle; (void)dx; (void)dy; (void)wheel;
    return -1;
}

int32_t thocky_vinput_type_text(int64_t handle, const uint8_t *utf8, size_t utf8_len) {
    (void)handle; (void)utf8; (void)utf8_len;
    return THOCKY_VINPUT_TYPE_ERR;
}

int32_t thocky_check_access(const uint8_t *path, size_t path_len, int32_t write) {
    (void)path; (void)path_len; (void)write;
    return 0;
}

int32_t thocky_is_gui_pid_alive(uint32_t pid) {
    (void)pid;
    return 0;
}

int32_t thocky_autostart_get(void) { return -1; }
int32_t thocky_autostart_set(int32_t enabled, const uint8_t *exe_utf8, size_t exe_len) {
    (void)enabled; (void)exe_utf8; (void)exe_len;
    return -1;
}

int32_t thocky_desktop_integrate(const uint8_t *exe_utf8, size_t exe_len) {
    (void)exe_utf8; (void)exe_len;
    return -1;
}

void thocky_detach_console_if_owned(void) {
}

int32_t thocky_daemon_acquire_lock(void) { return 1; }
void    thocky_daemon_release_lock(void) {}
int32_t thocky_daemon_should_stop(void) { return 0; }
int32_t thocky_daemon_is_running(void) { return -1; }
int32_t thocky_daemon_start(const uint8_t *exe_utf8, size_t exe_len) {
    (void)exe_utf8; (void)exe_len;
    return -1;
}

int32_t thocky_daemon_stop(void) { return -1; }

int32_t thocky_register_uninstall(const uint8_t *exe_utf8, size_t exe_len, const uint8_t *ver_utf8, size_t ver_len) {
    (void)exe_utf8; (void)exe_len; (void)ver_utf8; (void)ver_len;
    return -1;
}

int32_t thocky_unregister_uninstall(void) { return -1; }
void thocky_cleanup_old_binary(void) {}
int32_t thocky_rollback_binary(void) { return -1; }
int32_t thocky_gui_acquire_lock(void) { return 1; }
void thocky_gui_release_lock(void) {}

int64_t thocky_active_window_app(uint8_t *out_buf, size_t out_cap) {
    (void)out_buf; (void)out_cap;
    return 0;
}

int64_t thocky_lzma_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    return thocky_lzma_decompress_impl(src, src_len, dst, dst_cap);
}

int64_t thocky_http_get(const uint8_t *url, size_t url_len, uint8_t *out_buf, size_t out_cap) {
    (void)url; (void)url_len; (void)out_buf; (void)out_cap;
    return -1;
}

int32_t thocky_http_download_file(const uint8_t *url, size_t url_len, const uint8_t *dest, size_t dest_len) {
    (void)url; (void)url_len; (void)dest; (void)dest_len;
    return -1;
}

int32_t thocky_file_sha256(const uint8_t *path, size_t path_len, uint8_t *out_hex, size_t out_cap) {
    (void)path; (void)path_len; (void)out_hex; (void)out_cap;
    return -1;
}

int32_t thocky_apply_self_update(const uint8_t *staged_path, size_t staged_len, int32_t relaunch_gui) {
    (void)staged_path; (void)staged_len; (void)relaunch_gui;
    return -1;
}

int64_t thocky_http_get_async_start(const uint8_t *url, size_t url_len, size_t max_bytes) {
    (void)url; (void)url_len; (void)max_bytes;
    return 0;
}

int64_t thocky_http_get_async_poll(int64_t task, uint8_t *out_buf, size_t out_cap) {
    (void)task; (void)out_buf; (void)out_cap;
    return -1;
}

void thocky_http_get_async_cancel(int64_t task) { (void)task; }

int64_t thocky_http_dl_async_start(const uint8_t *url, size_t url_len, const uint8_t *dest, size_t dest_len) {
    (void)url; (void)url_len; (void)dest; (void)dest_len;
    return 0;
}

int32_t thocky_http_dl_async_poll(int64_t task) {
    (void)task;
    return -1;
}

int64_t thocky_evdev_enumerate(uint8_t *out_buf, size_t out_cap) {
    (void)out_buf; (void)out_cap;
    return 0;
}

int64_t thocky_evdev_open(const uint8_t *path, size_t path_len) {
    (void)path; (void)path_len;
    return 0;
}

void thocky_evdev_close(int64_t handle) { (void)handle; }

int32_t thocky_evdev_poll_read(int64_t handle, uint8_t *out_frames, size_t out_cap) {
    (void)handle; (void)out_frames; (void)out_cap;
    return 0;
}
