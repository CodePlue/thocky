// Thocky macOS native platform implementation (IOKit HID + CoreGraphics + curl + RFC 6234 SHA-256).
// Links only standard Apple system frameworks: IOKit, CoreFoundation, CoreGraphics.
#define _POSIX_C_SOURCE 200809L

#include "thocky_platform.h"
#include "thocky_sha256.h"
#include "thocky_lzma.h"

#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/hid/IOHIDKeys.h>
#include <IOKit/hid/IOHIDManager.h>
#include <mach-o/dyld.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static _Thread_local int32_t g_mf_last_err = 0;

int32_t thocky_last_error(void) {
    return g_mf_last_err;
}

static void sanitize_field(char *s) {
    for (char *p = s; *p; p++) {
        if (*p == '\t' || *p == '\n' || *p == '\r') *p = ' ';
    }
}

static int copy_path_cstr(const uint8_t *path, size_t len, char *dst, size_t cap) {
    if (!path || len == 0 || len >= cap) {
        g_mf_last_err = EINVAL;
        return -1;
    }
    memcpy(dst, path, len);
    dst[len] = '\0';
    return 0;
}

static bool url_is_https(const char *url) {
    return url && strncmp(url, "https://", 8) == 0;
}

// ── IOKit IOHIDManager VIA/Vial Raw HID ─────────────────────────────────

typedef struct MacHidHandle {
    IOHIDDeviceRef  dev;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint8_t         in_buf[64];
    uint8_t         last_pkt[32];
    size_t          last_len;
    bool            has_pkt;
    bool            disconnected;
} MacHidHandle;

static void mac_hid_input_cb(
    void *ctx, IOReturn result, void *sender,
    IOHIDReportType type, uint32_t report_id, uint8_t *report, CFIndex report_len
) {
    (void)sender; (void)type; (void)report_id;
    MacHidHandle *h = (MacHidHandle *)ctx;
    pthread_mutex_lock(&h->mu);
    if (result == kIOReturnSuccess && report && report_len > 0) {
        size_t copy = (size_t)report_len < 32 ? (size_t)report_len : 32;
        memset(h->last_pkt, 0, 32);
        memcpy(h->last_pkt, report, copy);
        h->last_len = copy;
        h->has_pkt = true;
        pthread_cond_signal(&h->cv);
    }
    pthread_mutex_unlock(&h->mu);
}

static void mac_hid_remove_cb(void *ctx, IOReturn result, void *sender) {
    (void)result; (void)sender;
    MacHidHandle *h = (MacHidHandle *)ctx;
    pthread_mutex_lock(&h->mu);
    h->disconnected = true;
    pthread_cond_signal(&h->cv);
    pthread_mutex_unlock(&h->mu);
}

static int cf_int_prop(IOHIDDeviceRef dev, CFStringRef key) {
    CFTypeRef ref = IOHIDDeviceGetProperty(dev, key);
    int v = 0;
    if (ref && CFGetTypeID(ref) == CFNumberGetTypeID()) {
        CFNumberGetValue((CFNumberRef)ref, kCFNumberIntType, &v);
    }
    return v;
}

static void cf_str_prop(IOHIDDeviceRef dev, CFStringRef key, char *out, size_t cap) {
    out[0] = '\0';
    CFTypeRef ref = IOHIDDeviceGetProperty(dev, key);
    if (ref && CFGetTypeID(ref) == CFStringGetTypeID()) {
        CFStringGetCString((CFStringRef)ref, out, (CFIndex)cap, kCFStringEncodingUTF8);
    }
}

int64_t thocky_hid_enumerate(uint8_t *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return 0;
    IOHIDManagerRef mgr = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
    if (!mgr) return 0;

    int page = 0xFF60;
    CFNumberRef page_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &page);
    CFMutableDictionaryRef match = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks
    );
    CFDictionarySetValue(match, CFSTR(kIOHIDPrimaryUsagePageKey), page_num);
    IOHIDManagerSetDeviceMatching(mgr, match);
    CFRelease(page_num);
    CFRelease(match);

    if (IOHIDManagerOpen(mgr, kIOHIDOptionsTypeNone) != kIOReturnSuccess) {
        CFRelease(mgr);
        return 0;
    }

    CFSetRef set = IOHIDManagerCopyDevices(mgr);
    size_t pos = 0;
    if (set) {
        CFIndex n = CFSetGetCount(set);
        IOHIDDeviceRef *devs = (IOHIDDeviceRef *)calloc((size_t)n, sizeof(IOHIDDeviceRef));
        if (devs) {
            CFSetGetValues(set, (const void **)devs);
            for (int prio = 2; prio >= 1; prio--) {
                for (CFIndex i = 0; i < n; i++) {
                    int usage = cf_int_prop(devs[i], CFSTR(kIOHIDPrimaryUsageKey));
                    int p = (usage == 0x61) ? 2 : 1;
                    if (p != prio) continue;
                    int vid = cf_int_prop(devs[i], CFSTR(kIOHIDVendorIDKey));
                    int pid = cf_int_prop(devs[i], CFSTR(kIOHIDProductIDKey));
                    int loc = cf_int_prop(devs[i], CFSTR(kIOHIDLocationIDKey));
                    char prod[256];
                    cf_str_prop(devs[i], CFSTR(kIOHIDProductKey), prod, sizeof(prod));
                    if (prod[0] == '\0') snprintf(prod, sizeof(prod), "HID %04X:%04X", vid, pid);
                    sanitize_field(prod);
                    char rec[1024];
                    int rn = snprintf(
                        rec, sizeof(rec),
                        "iokit://%04X:%04X@%08X\t%04X\t%04X\t1\t1\t%s\n",
                        vid, pid, loc, vid, pid, prod
                    );
                    if (rn > 0 && pos + (size_t)rn <= out_cap) {
                        memcpy(out_buf + pos, rec, (size_t)rn);
                        pos += (size_t)rn;
                    }
                }
            }
            free(devs);
        }
        CFRelease(set);
    }
    IOHIDManagerClose(mgr, kIOHIDOptionsTypeNone);
    CFRelease(mgr);
    return (int64_t)pos;
}

int64_t thocky_hid_open(const uint8_t *path, size_t path_len) {
    char cpath[256];
    if (copy_path_cstr(path, path_len, cpath, sizeof(cpath)) != 0) return 0;
    unsigned int want_vid = 0, want_pid = 0, want_loc = 0;
    if (sscanf(cpath, "iokit://%x:%x@%x", &want_vid, &want_pid, &want_loc) != 3) {
        g_mf_last_err = EINVAL;
        return 0;
    }

    IOHIDManagerRef mgr = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
    if (!mgr) return 0;
    int page = 0xFF60;
    CFNumberRef page_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &page);
    CFMutableDictionaryRef match = CFDictionaryCreateMutable(
        kCFAllocatorDefault, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks
    );
    CFDictionarySetValue(match, CFSTR(kIOHIDPrimaryUsagePageKey), page_num);
    IOHIDManagerSetDeviceMatching(mgr, match);
    CFRelease(page_num);
    CFRelease(match);
    if (IOHIDManagerOpen(mgr, kIOHIDOptionsTypeNone) != kIOReturnSuccess) {
        CFRelease(mgr);
        return 0;
    }

    IOHIDDeviceRef found = NULL;
    CFSetRef set = IOHIDManagerCopyDevices(mgr);
    if (set) {
        CFIndex n = CFSetGetCount(set);
        IOHIDDeviceRef *devs = (IOHIDDeviceRef *)calloc((size_t)n, sizeof(IOHIDDeviceRef));
        if (devs) {
            CFSetGetValues(set, (const void **)devs);
            for (CFIndex i = 0; i < n; i++) {
                if ((unsigned)cf_int_prop(devs[i], CFSTR(kIOHIDVendorIDKey)) == want_vid
                    && (unsigned)cf_int_prop(devs[i], CFSTR(kIOHIDProductIDKey)) == want_pid
                    && (unsigned)cf_int_prop(devs[i], CFSTR(kIOHIDLocationIDKey)) == want_loc) {
                    found = devs[i];
                    CFRetain(found);
                    break;
                }
            }
            free(devs);
        }
        CFRelease(set);
    }
    IOHIDManagerClose(mgr, kIOHIDOptionsTypeNone);
    CFRelease(mgr);
    if (!found) {
        g_mf_last_err = ENOENT;
        return 0;
    }
    if (IOHIDDeviceOpen(found, kIOHIDOptionsTypeNone) != kIOReturnSuccess) {
        CFRelease(found);
        g_mf_last_err = EACCES;
        return 0;
    }

    MacHidHandle *h = (MacHidHandle *)calloc(1, sizeof(MacHidHandle));
    if (!h) {
        IOHIDDeviceClose(found, kIOHIDOptionsTypeNone);
        CFRelease(found);
        return 0;
    }
    h->dev = found;
    pthread_mutex_init(&h->mu, NULL);
    pthread_cond_init(&h->cv, NULL);
    IOHIDDeviceRegisterInputReportCallback(h->dev, h->in_buf, (CFIndex)sizeof(h->in_buf), mac_hid_input_cb, h);
    IOHIDDeviceRegisterRemovalCallback(h->dev, mac_hid_remove_cb, h);
    IOHIDDeviceScheduleWithRunLoop(h->dev, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    return (int64_t)(uintptr_t)h;
}

void thocky_hid_close(int64_t handle) {
    if (handle <= 0) return;
    MacHidHandle *h = (MacHidHandle *)(uintptr_t)handle;
    IOHIDDeviceUnscheduleFromRunLoop(h->dev, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
    IOHIDDeviceClose(h->dev, kIOHIDOptionsTypeNone);
    CFRelease(h->dev);
    pthread_cond_destroy(&h->cv);
    pthread_mutex_destroy(&h->mu);
    free(h);
}

int32_t thocky_hid_transact(
    int64_t handle, const uint8_t *req, size_t req_len,
    uint8_t *resp, size_t resp_cap, uint32_t timeout_ms
) {
    if (handle <= 0 || !req || req_len == 0 || !resp || resp_cap < 32) {
        return THOCKY_HID_ERR_DISCONNECT;
    }
    MacHidHandle *h = (MacHidHandle *)(uintptr_t)handle;
    uint8_t pkt[32];
    memset(pkt, 0, sizeof(pkt));
    memcpy(pkt, req, req_len < 32 ? req_len : 32);

    pthread_mutex_lock(&h->mu);
    h->has_pkt = false;
    bool disc = h->disconnected;
    pthread_mutex_unlock(&h->mu);
    if (disc) return THOCKY_HID_ERR_DISCONNECT;

    IOReturn ir = IOHIDDeviceSetReport(h->dev, kIOHIDReportTypeOutput, 0, pkt, 32);
    if (ir != kIOReturnSuccess) return THOCKY_HID_ERR_DISCONNECT;

    // Pump runloop briefly while waiting for the input report callback.
    uint32_t waited = 0;
    while (waited < timeout_ms) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.005, true);
        pthread_mutex_lock(&h->mu);
        if (h->disconnected) {
            pthread_mutex_unlock(&h->mu);
            return THOCKY_HID_ERR_DISCONNECT;
        }
        if (h->has_pkt) {
            size_t copy = h->last_len < 32 ? h->last_len : 32;
            memset(resp, 0, 32);
            memcpy(resp, h->last_pkt, copy);
            h->has_pkt = false;
            pthread_mutex_unlock(&h->mu);
            return (int32_t)copy;
        }
        pthread_mutex_unlock(&h->mu);
        waited += 5;
    }
    return THOCKY_HID_ERR_TIMEOUT;
}

// ── CoreGraphics Virtual Input ──────────────────────────────────────────

static CGKeyCode evdev_to_mac_keycode(uint16_t ev) {
    switch (ev) {
        case 30: return 0;   // A
        case 31: return 1;   // S
        case 32: return 2;   // D
        case 33: return 3;   // F
        case 35: return 4;   // H
        case 34: return 5;   // G
        case 44: return 6;   // Z
        case 45: return 7;   // X
        case 46: return 8;   // C
        case 47: return 9;   // V
        case 48: return 11;  // B
        case 16: return 12;  // Q
        case 17: return 13;  // W
        case 18: return 14;  // E
        case 19: return 15;  // R
        case 21: return 16;  // Y
        case 20: return 17;  // T
        case 2:  return 18;  // 1
        case 3:  return 19;  // 2
        case 4:  return 20;  // 3
        case 5:  return 21;  // 4
        case 7:  return 22;  // 6
        case 6:  return 23;  // 5
        case 13: return 24;  // =
        case 10: return 25;  // 9
        case 8:  return 26;  // 7
        case 12: return 27;  // -
        case 9:  return 28;  // 8
        case 11: return 29;  // 0
        case 27: return 30;  // ]
        case 24: return 31;  // O
        case 22: return 32;  // U
        case 26: return 33;  // [
        case 23: return 34;  // I
        case 25: return 35;  // P
        case 28: return 36;  // Return
        case 38: return 37;  // L
        case 36: return 38;  // J
        case 40: return 39;  // '
        case 37: return 40;  // K
        case 39: return 41;  // ;
        case 43: return 42;  // \
        case 51: return 43;  // ,
        case 53: return 44;  // /
        case 49: return 45;  // N
        case 50: return 46;  // M
        case 52: return 47;  // .
        case 15: return 48;  // Tab
        case 57: return 49;  // Space
        case 41: return 50;  // `
        case 14: return 51;  // Delete/Backspace
        case 1:  return 53;  // Escape
        case 125: return 55; // Command
        case 42: return 56;  // LShift
        case 56: return 58;  // LAlt/Option
        case 29: return 59;  // LCtrl
        case 54: return 60;  // RShift
        case 100: return 61; // RAlt
        case 97: return 62;  // RCtrl
        case 105: return 123; // Left
        case 106: return 124; // Right
        case 108: return 125; // Down
        case 103: return 126; // Up
        default: return 0xFFFF;
    }
}

int32_t thocky_vinput_is_ready(void) { return 1; }
int64_t thocky_vinput_open(void) { return 1; }
void    thocky_vinput_close(int64_t handle) { (void)handle; }

int32_t thocky_vinput_key(int64_t handle, uint16_t evdev_code, int32_t pressed) {
    (void)handle;
    CGKeyCode kc = evdev_to_mac_keycode(evdev_code);
    if (kc == 0xFFFF) return -1;
    CGEventRef ev = CGEventCreateKeyboardEvent(NULL, kc, pressed != 0);
    if (!ev) return -1;
    CGEventPost(kCGHIDEventTap, ev);
    CFRelease(ev);
    return 0;
}

int32_t thocky_vinput_mouse_move(int64_t handle, int32_t dx, int32_t dy, int32_t wheel) {
    (void)handle; (void)dx; (void)dy;
    if (wheel != 0) {
        CGEventRef ev = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitLine, 1, wheel);
        if (ev) {
            CGEventPost(kCGHIDEventTap, ev);
            CFRelease(ev);
        }
    }
    return 0;
}

int32_t thocky_vinput_type_text(int64_t handle, const uint8_t *utf8, size_t utf8_len) {
    (void)handle;
    if (!utf8 || utf8_len == 0) return THOCKY_VINPUT_TYPE_OK;
    CFStringRef s = CFStringCreateWithBytes(kCFAllocatorDefault, utf8, (CFIndex)utf8_len, kCFStringEncodingUTF8, false);
    if (!s) return THOCKY_VINPUT_TYPE_ERR;
    CFIndex len = CFStringGetLength(s);
    UniChar *chars = (UniChar *)malloc((size_t)len * sizeof(UniChar));
    if (!chars) { CFRelease(s); return THOCKY_VINPUT_TYPE_ERR; }
    CFStringGetCharacters(s, CFRangeMake(0, len), chars);
    CGEventRef ev_d = CGEventCreateKeyboardEvent(NULL, 0, true);
    CGEventRef ev_u = CGEventCreateKeyboardEvent(NULL, 0, false);
    if (ev_d && ev_u) {
        CGEventKeyboardSetUnicodeString(ev_d, (UniCharCount)len, chars);
        CGEventKeyboardSetUnicodeString(ev_u, (UniCharCount)len, chars);
        CGEventPost(kCGHIDEventTap, ev_d);
        CGEventPost(kCGHIDEventTap, ev_u);
    }
    if (ev_d) CFRelease(ev_d);
    if (ev_u) CFRelease(ev_u);
    free(chars);
    CFRelease(s);
    return THOCKY_VINPUT_TYPE_OK;
}

// ── OS Helpers, Locks, curl HTTPS, SHA-256 & Self-Update ────────────────

int32_t thocky_check_access(const uint8_t *path, size_t path_len, int32_t write_mode) {
    char cpath[512];
    if (copy_path_cstr(path, path_len, cpath, sizeof(cpath)) != 0) return 0;
    return (access(cpath, write_mode ? (R_OK | W_OK) : R_OK) == 0) ? 1 : 0;
}

int32_t thocky_is_gui_pid_alive(uint32_t pid) {
    if (pid == 0 || pid == (uint32_t)getpid()) return 0;
    return (kill((pid_t)pid, 0) == 0 || errno == EPERM) ? 1 : 0;
}

int32_t thocky_autostart_get(void) { return -1; }
int32_t thocky_autostart_set(int32_t e, const uint8_t *p, size_t l) { (void)e; (void)p; (void)l; return -1; }
int32_t thocky_desktop_integrate(const uint8_t *p, size_t l) { (void)p; (void)l; return -1; }
void    thocky_detach_console_if_owned(void) {}

static int g_daemon_lock_fd = -1;
static int g_gui_lock_fd = -1;
static volatile sig_atomic_t g_stop_flag = 0;

static void mac_sig_handler(int sig) { (void)sig; g_stop_flag = 1; }

int32_t thocky_daemon_acquire_lock(void) {
    int fd = open("/tmp/thocky-daemon.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB) != 0) { if (fd >= 0) close(fd); return 0; }
    g_daemon_lock_fd = fd;
    signal(SIGTERM, mac_sig_handler);
    return 1;
}

void thocky_daemon_release_lock(void) {
    if (g_daemon_lock_fd >= 0) { close(g_daemon_lock_fd); g_daemon_lock_fd = -1; }
}

int32_t thocky_daemon_should_stop(void) { return g_stop_flag ? 1 : 0; }
int32_t thocky_daemon_is_running(void) { return -1; }
int32_t thocky_daemon_start(const uint8_t *p, size_t l) { (void)p; (void)l; return -1; }
int32_t thocky_daemon_stop(void) { return -1; }

int32_t thocky_gui_acquire_lock(void) {
    int fd = open("/tmp/thocky-gui.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return 1;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) { close(fd); return 0; }
    g_gui_lock_fd = fd;
    return 1;
}

void thocky_gui_release_lock(void) {
    if (g_gui_lock_fd >= 0) { close(g_gui_lock_fd); g_gui_lock_fd = -1; }
}

int32_t thocky_register_uninstall(const uint8_t *e, size_t el, const uint8_t *v, size_t vl) {
    (void)e; (void)el; (void)v; (void)vl; return -1;
}
int32_t thocky_unregister_uninstall(void) { return -1; }

void thocky_cleanup_old_binary(void) {
    char exe[1024]; uint32_t sz = sizeof(exe) - 16;
    if (_NSGetExecutablePath(exe, &sz) == 0) {
        char oldp[1040];
        snprintf(oldp, sizeof(oldp), "%s.old", exe);
        unlink(oldp);
    }
}

int32_t thocky_rollback_binary(void) {
    char exe[1024]; uint32_t sz = sizeof(exe) - 16;
    if (_NSGetExecutablePath(exe, &sz) != 0) return -1;
    char oldp[1040];
    snprintf(oldp, sizeof(oldp), "%s.old", exe);
    if (access(oldp, R_OK | X_OK) != 0) return -1;
    return (rename(oldp, exe) == 0) ? 0 : -1;
}

int64_t thocky_active_window_app(uint8_t *out_buf, size_t out_cap) {
    (void)out_buf; (void)out_cap;
    return 0;
}

int64_t thocky_lzma_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    return thocky_lzma_decompress_impl(src, src_len, dst, dst_cap);
}

static int mac_run_curl_capture(const char *url, uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        char *argv[] = { "curl", "-fsSL", "--max-time", "15", "-A", "Thocky-Updater", (char *)url, NULL };
        execvp("curl", argv);
        _exit(127);
    }
    close(pfd[1]);
    size_t total = 0;
    while (total < out_cap) {
        ssize_t n = read(pfd[0], out_buf + total, out_cap - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    close(pfd[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return -1;
    *out_len = total;
    return 0;
}

int64_t thocky_http_get(const uint8_t *url, size_t url_len, uint8_t *out_buf, size_t out_cap) {
    char curl_url[2048];
    if (!out_buf || out_cap == 0 || copy_path_cstr(url, url_len, curl_url, sizeof(curl_url)) != 0) return -1;
    if (!url_is_https(curl_url)) return -1;
    size_t got = 0;
    return (mac_run_curl_capture(curl_url, out_buf, out_cap, &got) == 0) ? (int64_t)got : -1;
}

int32_t thocky_http_download_file(const uint8_t *url, size_t url_len, const uint8_t *dest, size_t dest_len) {
    char curl_url[2048], dst[1024];
    if (copy_path_cstr(url, url_len, curl_url, sizeof(curl_url)) != 0) return -1;
    if (copy_path_cstr(dest, dest_len, dst, sizeof(dst)) != 0) return -1;
    if (!url_is_https(curl_url)) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        char *argv[] = { "curl", "-fsSL", "--max-time", "120", "-A", "Thocky-Updater", "-o", dst, curl_url, NULL };
        execvp("curl", argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

int32_t thocky_file_sha256(const uint8_t *path, size_t path_len, uint8_t *out_hex, size_t out_cap) {
    char cpath[1024];
    if (!out_hex || out_cap < 64 || copy_path_cstr(path, path_len, cpath, sizeof(cpath)) != 0) return -1;
    FILE *f = fopen(cpath, "rb");
    if (!f) return -1;
    ThockySha256Ctx ctx;
    thocky_sha256_init(&ctx);
    uint8_t buf[16384];
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), f);
        if (n > 0) thocky_sha256_update(&ctx, buf, n);
        if (n < sizeof(buf)) break;
    }
    fclose(f);
    char hex[65];
    thocky_sha256_final_hex(&ctx, hex);
    memcpy(out_hex, hex, 64);
    return 64;
}

int32_t thocky_apply_self_update(const uint8_t *staged_path, size_t staged_len, int32_t relaunch_gui) {
    char staged[1024], exe[1024];
    if (copy_path_cstr(staged_path, staged_len, staged, sizeof(staged)) != 0) return -1;
    uint32_t sz = sizeof(exe) - 16;
    if (_NSGetExecutablePath(exe, &sz) != 0) return -1;
    char oldp[1040];
    snprintf(oldp, sizeof(oldp), "%s.old", exe);
    unlink(oldp);
    (void)link(exe, oldp);
    if (chmod(staged, 0755) != 0 || rename(staged, exe) != 0) return -1;
    if (relaunch_gui != 0 && fork() == 0) {
        setsid();
        char *argv[] = { exe, NULL };
        execv(exe, argv);
        _exit(127);
    }
    return 0;
}

int64_t thocky_http_get_async_start(const uint8_t *u, size_t ul, size_t m) { (void)u; (void)ul; (void)m; return 0; }
int64_t thocky_http_get_async_poll(int64_t t, uint8_t *b, size_t c) { (void)t; (void)b; (void)c; return -1; }
void    thocky_http_get_async_cancel(int64_t t) { (void)t; }
int64_t thocky_http_dl_async_start(const uint8_t *u, size_t ul, const uint8_t *d, size_t dl) { (void)u; (void)ul; (void)d; (void)dl; return 0; }
int32_t thocky_http_dl_async_poll(int64_t t) { (void)t; return -1; }

int64_t thocky_evdev_enumerate(uint8_t *out_buf, size_t out_cap) { (void)out_buf; (void)out_cap; return 0; }
int64_t thocky_evdev_open(const uint8_t *path, size_t path_len) { (void)path; (void)path_len; return 0; }
void    thocky_evdev_close(int64_t handle) { (void)handle; }
int32_t thocky_evdev_poll_read(int64_t handle, uint8_t *out_frames, size_t out_cap) {
    (void)handle; (void)out_frames; (void)out_cap; return 0;
}
