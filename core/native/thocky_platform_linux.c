// Thocky Linux native platform implementation (zero external dependencies, libc only).
// Implements /sys/class/hidraw discovery, persistent /dev/hidraw* I/O, built-in /dev/uinput
// virtual keyboard + mouse, non-blocking evdev fallback, and /proc/<pid>/cmdline checking.
#define _POSIX_C_SOURCE 200809L

#include "thocky_platform.h"
#include "thocky_sha256.h"
#include "thocky_lzma.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static _Thread_local int32_t g_mf_last_err = 0;

int32_t thocky_last_error(void) {
    return g_mf_last_err;
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static bool is_known_vendor(uint16_t vid) {
    return vid == 0x239Au || vid == 0x2886u || vid == 0x2E8Au
        || vid == 0xFEEDu || vid == 0x3434u || vid == 0xCB10u;
}

// Returns priority: 2 = UsagePage 0xFF60 AND Usage 0x61 (canonical VIA Raw HID),
//                   1 = UsagePage 0xFF60 only, 0 = not VIA.
static int rdesc_via_priority(const uint8_t *buf, size_t len) {
    if (len < 3) return 0;
    bool has_ff60 = false;
    bool has_u61 = false;
    for (size_t i = 0; i + 2 < len; i++) {
        if (buf[i] == 0x06u && buf[i + 1] == 0x60u && buf[i + 2] == 0xFFu) {
            has_ff60 = true;
            // Check local Usage (0x09 0x61) within the next 16 bytes before End Collection (0xC0).
            for (size_t j = i + 3; j + 1 < len && j < i + 18; j++) {
                if (buf[j] == 0xC0u || buf[j] == 0x06u) break;
                if (buf[j] == 0x09u && buf[j + 1] == 0x61u) {
                    has_u61 = true;
                    break;
                }
            }
            if (has_u61) return 2;
        }
    }
    return has_ff60 ? 1 : 0;
}

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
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
    for (size_t i = 0; i < len; i++) {
        if (path[i] == 0) {
            g_mf_last_err = EINVAL;
            return -1;
        }
    }
    memcpy(dst, path, len);
    dst[len] = '\0';
    return 0;
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
                int pr = poll(&pfd, 1, 100);
                if (pr > 0) continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

// ── HID Enumeration & Persistent /dev/hidraw* Session ───────────────────

int64_t thocky_hid_enumerate(uint8_t *out_buf, size_t out_cap) {
    g_mf_last_err = 0;
    if (!out_buf || out_cap == 0) return 0;

    DIR *dir = opendir("/sys/class/hidraw");
    if (!dir) {
        g_mf_last_err = errno;
        return 0;
    }

    char *names[256];
    size_t count = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL && count < 256) {
        if (de->d_name[0] == '.') continue;
        char *dup = strdup(de->d_name);
        if (dup) names[count++] = dup;
    }
    closedir(dir);

    if (count > 1) {
        qsort(names, count, sizeof(char *), cmp_str_ptr);
    }

    typedef struct HidRec {
        int   prio;
        char *line;
    } HidRec;
    HidRec recs[256];
    size_t rec_count = 0;

    for (size_t i = 0; i < count; i++) {
        const char *entry = names[i];
        char uevent_path[512];
        char rdesc_path[512];
        char dev_node[512];
        snprintf(uevent_path, sizeof(uevent_path), "/sys/class/hidraw/%s/device/uevent", entry);
        snprintf(rdesc_path, sizeof(rdesc_path), "/sys/class/hidraw/%s/device/report_descriptor", entry);
        snprintf(dev_node, sizeof(dev_node), "/dev/%s", entry);

        FILE *uf = fopen(uevent_path, "r");
        if (!uf) continue;

        uint16_t vid = 0, pid = 0;
        char hid_name[256];
        snprintf(hid_name, sizeof(hid_name), "%s", entry);

        char line[512];
        while (fgets(line, sizeof(line), uf)) {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            if (strncmp(line, "HID_ID=", 7) == 0) {
                unsigned int bus = 0, v = 0, p = 0;
                if (sscanf(line + 7, "%x:%x:%x", &bus, &v, &p) == 3) {
                    vid = (uint16_t)(v & 0xFFFFu);
                    pid = (uint16_t)(p & 0xFFFFu);
                }
            } else if (strncmp(line, "HID_NAME=", 9) == 0) {
                snprintf(hid_name, sizeof(hid_name), "%s", line + 9);
            }
        }
        fclose(uf);

        int via_prio = 0;
        bool rdesc_read = false;
        int rfd = open(rdesc_path, O_RDONLY | O_CLOEXEC);
        if (rfd >= 0) {
            uint8_t rbuf[4096];
            ssize_t rn = read(rfd, rbuf, sizeof(rbuf));
            close(rfd);
            if (rn > 0) {
                rdesc_read = true;
                via_prio = rdesc_via_priority(rbuf, (size_t)rn);
            }
        }

        if ((via_prio > 0 || (!rdesc_read && is_known_vendor(vid))) && rec_count < 256) {
            int acc = (access(dev_node, R_OK | W_OK) == 0) ? 1 : 0;
            sanitize_field(hid_name);
            char rec[1024];
            int n = snprintf(
                rec, sizeof(rec),
                "%s\t%04X\t%04X\t%d\t%d\t%s\n",
                dev_node, (unsigned)vid, (unsigned)pid, via_prio > 0 ? 1 : 0, acc, hid_name
            );
            if (n > 0) {
                char *dup = strdup(rec);
                if (dup) {
                    recs[rec_count].prio = via_prio;
                    recs[rec_count].line = dup;
                    rec_count++;
                }
            }
        }
    }

    // Emit canonical Usage 0x61 matches first, then UsagePage-only matches, preserving path sort order.
    size_t pos = 0;
    for (int target_prio = 2; target_prio >= 0; target_prio--) {
        for (size_t i = 0; i < rec_count; i++) {
            if (recs[i].prio != target_prio) continue;
            size_t n = strlen(recs[i].line);
            if (pos + n <= out_cap) {
                memcpy(out_buf + pos, recs[i].line, n);
                pos += n;
            }
        }
    }
    for (size_t i = 0; i < rec_count; i++) free(recs[i].line);
    for (size_t i = 0; i < count; i++) free(names[i]);
    return (int64_t)pos;
}

int64_t thocky_hid_open(const uint8_t *path, size_t path_len) {
    char cpath[512];
    if (copy_path_cstr(path, path_len, cpath, sizeof(cpath)) != 0) return 0;

    int fd = open(cpath, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) {
        g_mf_last_err = errno;
        return 0;
    }
    g_mf_last_err = 0;
    return (int64_t)fd + 1;
}

void thocky_hid_close(int64_t handle) {
    if (handle > 0) {
        close((int)(handle - 1));
    }
}

static bool is_linux_disconnect_errno(int e) {
    return e == ENOENT || e == EACCES || e == EPIPE || e == EIO
        || e == ENODEV || e == ENXIO || e == ECONNRESET || e == EBADF;
}

int32_t thocky_hid_transact(
    int64_t handle,
    const uint8_t *req,
    size_t req_len,
    uint8_t *resp,
    size_t resp_cap,
    uint32_t timeout_ms
) {
    if (handle <= 0 || !req || req_len == 0 || !resp || resp_cap < 32) {
        g_mf_last_err = EINVAL;
        return THOCKY_HID_ERR_DISCONNECT;
    }
    int fd = (int)(handle - 1);
    uint8_t cmd = req[0];

    // Drain any stale unread packets before sending.
    uint8_t drain[64];
    for (int d = 0; d < 32; d++) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 0) <= 0) break;
        if (!(pfd.revents & POLLIN)) break;
        if (read(fd, drain, sizeof(drain)) <= 0) break;
    }

    // Linux hidraw expects leading 0x00 Report ID byte on write.
    uint8_t out[33];
    memset(out, 0, sizeof(out));
    size_t copy_req = req_len < 32 ? req_len : 32;
    memcpy(out + 1, req, copy_req);

    if (write_all_fd(fd, out, sizeof(out)) != 0) {
        g_mf_last_err = errno;
        return is_linux_disconnect_errno(errno) ? THOCKY_HID_ERR_DISCONNECT : THOCKY_HID_ERR_TRANSIENT;
    }

    uint64_t deadline = mono_ms() + (uint64_t)timeout_ms;
    uint8_t rbuf[64];

    for (;;) {
        uint64_t now = mono_ms();
        if (now >= deadline) {
            g_mf_last_err = ETIMEDOUT;
            return THOCKY_HID_ERR_TIMEOUT;
        }
        uint64_t rem = deadline - now;
        int wait_ms = rem > 10000u ? 10000 : (int)rem;

        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            g_mf_last_err = errno;
            return is_linux_disconnect_errno(errno) ? THOCKY_HID_ERR_DISCONNECT : THOCKY_HID_ERR_TRANSIENT;
        }
        if (pr == 0) {
            g_mf_last_err = ETIMEDOUT;
            return THOCKY_HID_ERR_TIMEOUT;
        }
        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
            g_mf_last_err = ENODEV;
            return THOCKY_HID_ERR_DISCONNECT;
        }

        ssize_t n = read(fd, rbuf, sizeof(rbuf));
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
            g_mf_last_err = errno;
            return is_linux_disconnect_errno(errno) ? THOCKY_HID_ERR_DISCONNECT : THOCKY_HID_ERR_TRANSIENT;
        }
        if (n == 0) continue;

        memset(resp, 0, 32);
        size_t copy_n = (size_t)n < 32 ? (size_t)n : 32;
        memcpy(resp, rbuf, copy_n);

        // Vial 0xFE replies overwrite byte 0 with status/data rather than echoing 0xFE.
        if (cmd == 0xFEu || resp[0] == cmd || resp[0] == 0xFFu) {
            g_mf_last_err = 0;
            return (int32_t)copy_n;
        }
    }
}

// ── Built-in Linux /dev/uinput Virtual Keyboard + Mouse ─────────────────

int32_t thocky_vinput_is_ready(void) {
    return (access("/dev/uinput", R_OK | W_OK) == 0) ? 1 : 0;
}

int64_t thocky_vinput_open(void) {
    int fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        g_mf_last_err = errno;
        return 0;
    }

    bool ok = true;
    if (ioctl(fd, UI_SET_EVBIT, EV_SYN) < 0) ok = false;
    if (ok && ioctl(fd, UI_SET_EVBIT, EV_KEY) < 0) ok = false;
    if (ok && ioctl(fd, UI_SET_EVBIT, EV_REL) < 0) ok = false;

    for (int k = 1; ok && k <= 248; k++) {
        if (ioctl(fd, UI_SET_KEYBIT, k) < 0) ok = false;
    }
    if (ok && ioctl(fd, UI_SET_KEYBIT, BTN_LEFT) < 0) ok = false;
    if (ok && ioctl(fd, UI_SET_KEYBIT, BTN_RIGHT) < 0) ok = false;
    if (ok && ioctl(fd, UI_SET_KEYBIT, BTN_MIDDLE) < 0) ok = false;
    if (ok && ioctl(fd, UI_SET_KEYBIT, BTN_SIDE) < 0) ok = false;
    if (ok && ioctl(fd, UI_SET_KEYBIT, BTN_EXTRA) < 0) ok = false;
    if (ok && ioctl(fd, UI_SET_RELBIT, REL_X) < 0) ok = false;
    if (ok && ioctl(fd, UI_SET_RELBIT, REL_Y) < 0) ok = false;
    if (ok && ioctl(fd, UI_SET_RELBIT, REL_WHEEL) < 0) ok = false;

    struct uinput_setup setup;
    memset(&setup, 0, sizeof(setup));
    setup.id.bustype = BUS_USB;
    setup.id.vendor = 0x239Au;
    setup.id.product = 0x4D46u;
    setup.id.version = 1u;
    snprintf(setup.name, UINPUT_MAX_NAME_SIZE, "Thocky Virtual Input");

    if (ok && ioctl(fd, UI_DEV_SETUP, &setup) < 0) ok = false;
    if (ok && ioctl(fd, UI_DEV_CREATE) < 0) ok = false;

    if (!ok) {
        g_mf_last_err = errno;
        close(fd);
        return 0;
    }

    // Brief settle so Wayland/libinput attaches to the newly created virtual device.
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 25 * 1000 * 1000 };
    nanosleep(&ts, NULL);
    g_mf_last_err = 0;
    return (int64_t)fd + 1;
}

void thocky_vinput_close(int64_t handle) {
    if (handle > 0) {
        int fd = (int)(handle - 1);
        (void)ioctl(fd, UI_DEV_DESTROY);
        close(fd);
    }
}

static int uinput_emit(int fd, uint16_t type, uint16_t code, int32_t value) {
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = type;
    ev.code = code;
    ev.value = value;
    if (write_all_fd(fd, (const uint8_t *)&ev, sizeof(ev)) != 0) {
        g_mf_last_err = errno;
        return -1;
    }
    return 0;
}

int32_t thocky_vinput_key(int64_t handle, uint16_t evdev_code, int32_t pressed) {
    if (handle <= 0) {
        g_mf_last_err = EBADF;
        return -1;
    }
    int fd = (int)(handle - 1);
    if (uinput_emit(fd, EV_KEY, evdev_code, pressed ? 1 : 0) != 0) return -1;
    if (uinput_emit(fd, EV_SYN, SYN_REPORT, 0) != 0) return -1;
    return 0;
}

int32_t thocky_vinput_mouse_move(int64_t handle, int32_t dx, int32_t dy, int32_t wheel) {
    if (handle <= 0) {
        g_mf_last_err = EBADF;
        return -1;
    }
    int fd = (int)(handle - 1);
    if (dx != 0 && uinput_emit(fd, EV_REL, REL_X, dx) != 0) return -1;
    if (dy != 0 && uinput_emit(fd, EV_REL, REL_Y, dy) != 0) return -1;
    if (wheel != 0 && uinput_emit(fd, EV_REL, REL_WHEEL, wheel) != 0) return -1;
    if (uinput_emit(fd, EV_SYN, SYN_REPORT, 0) != 0) return -1;
    return 0;
}

static bool ascii_to_linux_evdev(uint8_t b, bool *shift, uint16_t *code) {
    *shift = false;
    switch (b) {
        case 'a': *code = 30; return true;
        case 'b': *code = 48; return true;
        case 'c': *code = 46; return true;
        case 'd': *code = 32; return true;
        case 'e': *code = 18; return true;
        case 'f': *code = 33; return true;
        case 'g': *code = 34; return true;
        case 'h': *code = 35; return true;
        case 'i': *code = 23; return true;
        case 'j': *code = 36; return true;
        case 'k': *code = 37; return true;
        case 'l': *code = 38; return true;
        case 'm': *code = 50; return true;
        case 'n': *code = 49; return true;
        case 'o': *code = 24; return true;
        case 'p': *code = 25; return true;
        case 'q': *code = 16; return true;
        case 'r': *code = 19; return true;
        case 's': *code = 31; return true;
        case 't': *code = 20; return true;
        case 'u': *code = 22; return true;
        case 'v': *code = 47; return true;
        case 'w': *code = 17; return true;
        case 'x': *code = 45; return true;
        case 'y': *code = 21; return true;
        case 'z': *code = 44; return true;
        case 'A': *shift = true; *code = 30; return true;
        case 'B': *shift = true; *code = 48; return true;
        case 'C': *shift = true; *code = 46; return true;
        case 'D': *shift = true; *code = 32; return true;
        case 'E': *shift = true; *code = 18; return true;
        case 'F': *shift = true; *code = 33; return true;
        case 'G': *shift = true; *code = 34; return true;
        case 'H': *shift = true; *code = 35; return true;
        case 'I': *shift = true; *code = 23; return true;
        case 'J': *shift = true; *code = 36; return true;
        case 'K': *shift = true; *code = 37; return true;
        case 'L': *shift = true; *code = 38; return true;
        case 'M': *shift = true; *code = 50; return true;
        case 'N': *shift = true; *code = 49; return true;
        case 'O': *shift = true; *code = 24; return true;
        case 'P': *shift = true; *code = 25; return true;
        case 'Q': *shift = true; *code = 16; return true;
        case 'R': *shift = true; *code = 19; return true;
        case 'S': *shift = true; *code = 31; return true;
        case 'T': *shift = true; *code = 20; return true;
        case 'U': *shift = true; *code = 22; return true;
        case 'V': *shift = true; *code = 47; return true;
        case 'W': *shift = true; *code = 17; return true;
        case 'X': *shift = true; *code = 45; return true;
        case 'Y': *shift = true; *code = 21; return true;
        case 'Z': *shift = true; *code = 44; return true;
        case '1': *code = 2; return true;
        case '2': *code = 3; return true;
        case '3': *code = 4; return true;
        case '4': *code = 5; return true;
        case '5': *code = 6; return true;
        case '6': *code = 7; return true;
        case '7': *code = 8; return true;
        case '8': *code = 9; return true;
        case '9': *code = 10; return true;
        case '0': *code = 11; return true;
        case '!': *shift = true; *code = 2; return true;
        case '@': *shift = true; *code = 3; return true;
        case '#': *shift = true; *code = 4; return true;
        case '$': *shift = true; *code = 5; return true;
        case '%': *shift = true; *code = 6; return true;
        case '^': *shift = true; *code = 7; return true;
        case '&': *shift = true; *code = 8; return true;
        case '*': *shift = true; *code = 9; return true;
        case '(': *shift = true; *code = 10; return true;
        case ')': *shift = true; *code = 11; return true;
        case ' ': *code = 57; return true;
        case '\n': *code = 28; return true;
        case '\t': *code = 15; return true;
        case '-': *code = 12; return true;
        case '_': *shift = true; *code = 12; return true;
        case '=': *code = 13; return true;
        case '+': *shift = true; *code = 13; return true;
        case '[': *code = 26; return true;
        case '{': *shift = true; *code = 26; return true;
        case ']': *code = 27; return true;
        case '}': *shift = true; *code = 27; return true;
        case '\\': *code = 43; return true;
        case '|': *shift = true; *code = 43; return true;
        case ';': *code = 39; return true;
        case ':': *shift = true; *code = 39; return true;
        case '\'': *code = 40; return true;
        case '"': *shift = true; *code = 40; return true;
        case '`': *code = 41; return true;
        case '~': *shift = true; *code = 41; return true;
        case ',': *code = 51; return true;
        case '<': *shift = true; *code = 51; return true;
        case '.': *code = 52; return true;
        case '>': *shift = true; *code = 52; return true;
        case '/': *code = 53; return true;
        case '?': *shift = true; *code = 53; return true;
        default: return false;
    }
}

int32_t thocky_vinput_type_text(int64_t handle, const uint8_t *utf8, size_t utf8_len) {
    if (handle <= 0) {
        g_mf_last_err = EBADF;
        return THOCKY_VINPUT_TYPE_ERR;
    }
    if (!utf8 || utf8_len == 0) return THOCKY_VINPUT_TYPE_OK;

    // Verify all bytes are pure US-QWERTY ASCII before typing; otherwise signal ydotool fallback.
    for (size_t i = 0; i < utf8_len; i++) {
        bool sh = false;
        uint16_t kc = 0;
        if (!ascii_to_linux_evdev(utf8[i], &sh, &kc)) {
            return THOCKY_VINPUT_TYPE_FALLBACK;
        }
    }

    struct timespec tap_ts = { .tv_sec = 0, .tv_nsec = 4 * 1000 * 1000 };
    for (size_t i = 0; i < utf8_len; i++) {
        bool sh = false;
        uint16_t kc = 0;
        ascii_to_linux_evdev(utf8[i], &sh, &kc);
        if (sh && thocky_vinput_key(handle, 42u, 1) != 0) return THOCKY_VINPUT_TYPE_ERR;
        if (thocky_vinput_key(handle, kc, 1) != 0) return THOCKY_VINPUT_TYPE_ERR;
        nanosleep(&tap_ts, NULL);
        if (thocky_vinput_key(handle, kc, 0) != 0) return THOCKY_VINPUT_TYPE_ERR;
        if (sh && thocky_vinput_key(handle, 42u, 0) != 0) return THOCKY_VINPUT_TYPE_ERR;
        nanosleep(&tap_ts, NULL);
    }
    return THOCKY_VINPUT_TYPE_OK;
}

// ── Access Check, GUI PID Liveness, Autostart, & Evdev Reader ───────────

int32_t thocky_check_access(const uint8_t *path, size_t path_len, int32_t write_mode) {
    char cpath[512];
    if (copy_path_cstr(path, path_len, cpath, sizeof(cpath)) != 0) return 0;
    int mode = write_mode ? (R_OK | W_OK) : R_OK;
    return (access(cpath, mode) == 0) ? 1 : 0;
}

int32_t thocky_is_gui_pid_alive(uint32_t pid) {
    if (pid == 0 || pid == (uint32_t)getpid()) return 0;
    char pbuf[128];
    snprintf(pbuf, sizeof(pbuf), "/proc/%u/cmdline", (unsigned)pid);
    int fd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char cmd[2048];
    ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
    close(fd);
    if (n <= 0) return 0;
    for (ssize_t i = 0; i < n; i++) {
        if (cmd[i] == '\0') cmd[i] = ' ';
    }
    cmd[n] = '\0';
    return (strstr(cmd, "thocky") != NULL && strstr(cmd, "--daemon") == NULL) ? 1 : 0;
}

int32_t thocky_autostart_get(void) {
    return -1; // Linux uses XDG autostart in Blood (setup.blood)
}

int32_t thocky_autostart_set(int32_t enabled, const uint8_t *exe_utf8, size_t exe_len) {
    (void)enabled;
    (void)exe_utf8;
    (void)exe_len;
    return -1; // Linux uses XDG autostart in Blood (setup.blood)
}

int32_t thocky_desktop_integrate(const uint8_t *exe_utf8, size_t exe_len) {
    (void)exe_utf8;
    (void)exe_len;
    return -1; // Linux installs .desktop + .svg in Blood (setup.blood)
}

void thocky_detach_console_if_owned(void) {
}

static void runtime_lock_path(const char *filename, char *dst, size_t cap) {
    const char *rt = getenv("XDG_RUNTIME_DIR");
    if (rt && rt[0] != '\0') {
        snprintf(dst, cap, "%s/%s", rt, filename);
        return;
    }
    snprintf(dst, cap, "/tmp/%s-%u", filename, (unsigned)getuid());
}

static int g_daemon_lock_fd = -1;
static int g_gui_lock_fd = -1;
static volatile sig_atomic_t g_daemon_stop_flag = 0;

static void daemon_sig_handler(int sig) {
    (void)sig;
    g_daemon_stop_flag = 1;
}

int32_t thocky_daemon_acquire_lock(void) {
    char p[512];
    runtime_lock_path("thocky-daemon.lock", p, sizeof(p));
    int fd = open(p, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return 0;
    }
    if (ftruncate(fd, 0) == 0) {
        char pid_buf[32];
        int pn = snprintf(pid_buf, sizeof(pid_buf), "%u\n", (unsigned)getpid());
        if (pn > 0) (void)write(fd, pid_buf, (size_t)pn);
    }
    g_daemon_lock_fd = fd;
    g_daemon_stop_flag = 0;
    signal(SIGTERM, daemon_sig_handler);
    signal(SIGINT, daemon_sig_handler);
    return 1;
}

void thocky_daemon_release_lock(void) {
    if (g_daemon_lock_fd >= 0) {
        char p[512];
        runtime_lock_path("thocky-daemon.lock", p, sizeof(p));
        flock(g_daemon_lock_fd, LOCK_UN);
        close(g_daemon_lock_fd);
        g_daemon_lock_fd = -1;
        unlink(p);
    }
}

int32_t thocky_daemon_should_stop(void) {
    return g_daemon_stop_flag ? 1 : 0;
}

static pid_t read_daemon_lock_pid(void) {
    char p[512];
    runtime_lock_path("thocky-daemon.lock", p, sizeof(p));
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    unsigned long v = strtoul(buf, NULL, 10);
    return (v > 0) ? (pid_t)v : 0;
}

int32_t thocky_daemon_is_running(void) {
    pid_t pid = read_daemon_lock_pid();
    if (pid <= 0 || pid == getpid()) return 0;
    if (kill(pid, 0) != 0 && errno != EPERM) return 0;
    // Verify it is actually a thocky --daemon process (avoid PID reuse false positive).
    char pbuf[128];
    snprintf(pbuf, sizeof(pbuf), "/proc/%u/cmdline", (unsigned)pid);
    int fd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char cmd[2048];
    ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
    close(fd);
    if (n <= 0) return 0;
    for (ssize_t i = 0; i < n; i++) {
        if (cmd[i] == '\0') cmd[i] = ' ';
    }
    cmd[n] = '\0';
    return (strstr(cmd, "thocky") != NULL && strstr(cmd, "--daemon") != NULL) ? 1 : 0;
}

int32_t thocky_daemon_start(const uint8_t *exe_utf8, size_t exe_len) {
    if (thocky_daemon_is_running() == 1) return 1;
    char exe[1024];
    if (copy_path_cstr(exe_utf8, exe_len, exe, sizeof(exe)) != 0) return 0;
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        setsid();
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        char *argv[] = { exe, "--daemon", NULL };
        execv(exe, argv);
        _exit(127);
    }
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 25 * 1000 * 1000 };
    for (int i = 0; i < 10; i++) {
        if (thocky_daemon_is_running() == 1) return 1;
        nanosleep(&ts, NULL);
    }
    return 1;
}

int32_t thocky_daemon_stop(void) {
    if (thocky_daemon_is_running() != 1) return 0;
    pid_t pid = read_daemon_lock_pid();
    if (pid <= 0 || pid == getpid()) return 0;
    if (kill(pid, SIGTERM) != 0) return 0;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 50 * 1000 * 1000 };
    for (int i = 0; i < 20; i++) {
        if (thocky_daemon_is_running() == 0) return 1;
        nanosleep(&ts, NULL);
    }
    return 1;
}

int32_t thocky_gui_acquire_lock(void) {
    char p[512];
    runtime_lock_path("thocky-gui.lock", p, sizeof(p));
    int fd = open(p, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return 1; // fail open only if runtime dir unwritable
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return 0;
    }
    g_gui_lock_fd = fd;
    return 1;
}

void thocky_gui_release_lock(void) {
    if (g_gui_lock_fd >= 0) {
        flock(g_gui_lock_fd, LOCK_UN);
        close(g_gui_lock_fd);
        g_gui_lock_fd = -1;
    }
}

int32_t thocky_register_uninstall(const uint8_t *exe_utf8, size_t exe_len, const uint8_t *ver_utf8, size_t ver_len) {
    (void)exe_utf8; (void)exe_len; (void)ver_utf8; (void)ver_len;
    return -1;
}

int32_t thocky_unregister_uninstall(void) {
    return -1;
}

void thocky_cleanup_old_binary(void) {
    char self_exe[1024];
    ssize_t slen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
    if (slen <= 0 || slen >= (ssize_t)sizeof(self_exe) - 16) return;
    self_exe[slen] = '\0';
    char old_path[1040];
    snprintf(old_path, sizeof(old_path), "%s.old", self_exe);
    unlink(old_path);
}

int32_t thocky_rollback_binary(void) {
    char self_exe[1024];
    ssize_t slen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
    if (slen <= 0 || slen >= (ssize_t)sizeof(self_exe) - 16) return -1;
    self_exe[slen] = '\0';
    char old_path[1040];
    snprintf(old_path, sizeof(old_path), "%s.old", self_exe);
    if (access(old_path, R_OK | X_OK) != 0) return -1;
    if (rename(old_path, self_exe) != 0) {
        g_mf_last_err = errno;
        return -1;
    }
    return 0;
}

int64_t thocky_lzma_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    return thocky_lzma_decompress_impl(src, src_len, dst, dst_cap);
}

static bool url_is_https(const char *url) {
    return url && strncmp(url, "https://", 8) == 0;
}

static int run_http_capture(char *const argv[], uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(pfd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }

    close(pfd[1]);
    size_t total = 0;
    while (total < out_cap) {
        ssize_t n = read(pfd[0], out_buf + total, out_cap - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(pfd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return -1;
    }
    *out_len = total;
    return 0;
}

static int run_http_quiet(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

int64_t thocky_http_get(const uint8_t *url, size_t url_len, uint8_t *out_buf, size_t out_cap) {
    char curl_url[2048];
    if (!out_buf || out_cap == 0 || copy_path_cstr(url, url_len, curl_url, sizeof(curl_url)) != 0) {
        return -1;
    }
    if (!url_is_https(curl_url)) {
        g_mf_last_err = EINVAL;
        return -1;
    }
    size_t got = 0;
    char *curl_argv[] = {
        "curl", "-fsSL", "--max-time", "15",
        "-H", "Accept: application/vnd.github+json",
        "-A", "Thocky-Updater",
        curl_url, NULL
    };
    if (run_http_capture(curl_argv, out_buf, out_cap, &got) == 0) {
        return (int64_t)got;
    }
    char *wget_argv[] = {
        "wget", "-qO-", "-T", "15",
        "--header=Accept: application/vnd.github+json",
        "-U", "Thocky-Updater",
        curl_url, NULL
    };
    if (run_http_capture(wget_argv, out_buf, out_cap, &got) == 0) {
        return (int64_t)got;
    }
    return -1;
}

int32_t thocky_http_download_file(const uint8_t *url, size_t url_len, const uint8_t *dest, size_t dest_len) {
    char curl_url[2048];
    char dest_path[1024];
    if (copy_path_cstr(url, url_len, curl_url, sizeof(curl_url)) != 0) return -1;
    if (copy_path_cstr(dest, dest_len, dest_path, sizeof(dest_path)) != 0) return -1;
    if (!url_is_https(curl_url)) {
        g_mf_last_err = EINVAL;
        return -1;
    }
    char *curl_argv[] = {
        "curl", "-fsSL", "--max-time", "120",
        "-A", "Thocky-Updater",
        "-o", dest_path,
        curl_url, NULL
    };
    if (run_http_quiet(curl_argv) == 0) return 0;

    char *wget_argv[] = {
        "wget", "-q", "-T", "120",
        "-U", "Thocky-Updater",
        "-O", dest_path,
        curl_url, NULL
    };
    return (run_http_quiet(wget_argv) == 0) ? 0 : -1;
}

int32_t thocky_file_sha256(const uint8_t *path, size_t path_len, uint8_t *out_hex, size_t out_cap) {
    char cpath[1024];
    if (!out_hex || out_cap < 64 || copy_path_cstr(path, path_len, cpath, sizeof(cpath)) != 0) {
        return -1;
    }
    FILE *f = fopen(cpath, "rb");
    if (!f) {
        g_mf_last_err = errno;
        return -1;
    }
    ThockySha256Ctx ctx;
    thocky_sha256_init(&ctx);
    uint8_t buf[16384];
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), f);
        if (n > 0) thocky_sha256_update(&ctx, buf, n);
        if (n < sizeof(buf)) {
            if (ferror(f)) {
                fclose(f);
                return -1;
            }
            break;
        }
    }
    fclose(f);
    char hex[65];
    thocky_sha256_final_hex(&ctx, hex);
    memcpy(out_hex, hex, 64);
    return 64;
}

int32_t thocky_apply_self_update(const uint8_t *staged_path, size_t staged_len, int32_t relaunch_gui) {
    char staged[1024];
    if (copy_path_cstr(staged_path, staged_len, staged, sizeof(staged)) != 0) return -1;

    char self_exe[1024];
    ssize_t slen = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
    if (slen <= 0 || slen >= (ssize_t)sizeof(self_exe) - 16) {
        g_mf_last_err = errno;
        return -1;
    }
    self_exe[slen] = '\0';

    // Copy staged file into a sibling `<exe>.new` so rename() is guaranteed atomic on the same filesystem.
    char sibling[1040];
    snprintf(sibling, sizeof(sibling), "%s.new", self_exe);

    FILE *in = fopen(staged, "rb");
    if (!in) {
        g_mf_last_err = errno;
        return -1;
    }
    int out_fd = open(sibling, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (out_fd < 0) {
        g_mf_last_err = errno;
        fclose(in);
        return -1;
    }
    uint8_t buf[16384];
    bool ok = true;
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), in);
        if (n > 0 && write_all_fd(out_fd, buf, n) != 0) {
            g_mf_last_err = errno;
            ok = false;
            break;
        }
        if (n < sizeof(buf)) {
            if (ferror(in)) {
                g_mf_last_err = errno;
                ok = false;
            }
            break;
        }
    }
    fclose(in);
    if (ok && fchmod(out_fd, 0755) != 0) {
        g_mf_last_err = errno;
        ok = false;
    }
    close(out_fd);

    if (!ok) {
        unlink(sibling);
        return -1;
    }
    char old_path[1040];
    snprintf(old_path, sizeof(old_path), "%s.old", self_exe);
    unlink(old_path);
    // Best-effort hardlink backup of previous binary so `--rollback` works if new version fails.
    (void)link(self_exe, old_path);
    if (rename(sibling, self_exe) != 0) {
        g_mf_last_err = errno;
        unlink(sibling);
        return -1;
    }
    unlink(staged);

    if (relaunch_gui != 0) {
        pid_t pid = fork();
        if (pid == 0) {
            setsid();
            char *argv[] = { self_exe, NULL };
            execv(self_exe, argv);
            _exit(127);
        }
    }
    return 0;
}

// ── Background Async HTTP Workers (pthread) ─────────────────────────────

typedef struct ThockyAsyncGetTask {
    pthread_t thread;
    bool      joined;
    char      url[2048];
    size_t    max_bytes;
    uint8_t  *buf;
    size_t    got;
    int32_t   state; // 0=running, 1=ok, -1=failed
    pthread_mutex_t mu;
} ThockyAsyncGetTask;

static void *async_get_thread(void *arg) {
    ThockyAsyncGetTask *t = (ThockyAsyncGetTask *)arg;
    uint8_t *buf = (uint8_t *)malloc(t->max_bytes > 0 ? t->max_bytes : 1);
    int64_t n = -1;
    if (buf) {
        n = thocky_http_get((const uint8_t *)t->url, strlen(t->url), buf, t->max_bytes);
    }
    pthread_mutex_lock(&t->mu);
    if (n >= 0 && buf) {
        t->buf = buf;
        t->got = (size_t)n;
        t->state = 1;
    } else {
        free(buf);
        t->state = -1;
    }
    pthread_mutex_unlock(&t->mu);
    return NULL;
}

int64_t thocky_http_get_async_start(const uint8_t *url, size_t url_len, size_t max_bytes) {
    if (!url || url_len == 0 || max_bytes == 0 || max_bytes > (4u * 1024u * 1024u)) return 0;
    ThockyAsyncGetTask *t = (ThockyAsyncGetTask *)calloc(1, sizeof(ThockyAsyncGetTask));
    if (!t) return 0;
    if (copy_path_cstr(url, url_len, t->url, sizeof(t->url)) != 0 || !url_is_https(t->url)) {
        free(t);
        return 0;
    }
    t->max_bytes = max_bytes;
    pthread_mutex_init(&t->mu, NULL);
    if (pthread_create(&t->thread, NULL, async_get_thread, t) != 0) {
        pthread_mutex_destroy(&t->mu);
        free(t);
        return 0;
    }
    return (int64_t)(uintptr_t)t;
}

int64_t thocky_http_get_async_poll(int64_t task, uint8_t *out_buf, size_t out_cap) {
    if (task <= 0) return -1;
    ThockyAsyncGetTask *t = (ThockyAsyncGetTask *)(uintptr_t)task;
    pthread_mutex_lock(&t->mu);
    int32_t st = t->state;
    pthread_mutex_unlock(&t->mu);
    if (st == 0) return -2;

    if (!t->joined) {
        pthread_join(t->thread, NULL);
        t->joined = true;
    }
    int64_t res = -1;
    if (st == 1 && out_buf && out_cap > 0 && t->buf) {
        size_t copy = t->got < out_cap ? t->got : out_cap;
        memcpy(out_buf, t->buf, copy);
        res = (int64_t)copy;
    }
    free(t->buf);
    pthread_mutex_destroy(&t->mu);
    free(t);
    return res;
}

void thocky_http_get_async_cancel(int64_t task) {
    if (task <= 0) return;
    ThockyAsyncGetTask *t = (ThockyAsyncGetTask *)(uintptr_t)task;
    if (!t->joined) {
        pthread_join(t->thread, NULL);
        t->joined = true;
    }
    free(t->buf);
    pthread_mutex_destroy(&t->mu);
    free(t);
}

typedef struct ThockyAsyncDlTask {
    pthread_t thread;
    char      url[2048];
    char      dest[1024];
    int32_t   state; // 0=running, 1=ok, -1=failed
    pthread_mutex_t mu;
} ThockyAsyncDlTask;

static void *async_dl_thread(void *arg) {
    ThockyAsyncDlTask *t = (ThockyAsyncDlTask *)arg;
    int32_t rc = thocky_http_download_file(
        (const uint8_t *)t->url, strlen(t->url),
        (const uint8_t *)t->dest, strlen(t->dest)
    );
    pthread_mutex_lock(&t->mu);
    t->state = (rc == 0) ? 1 : -1;
    pthread_mutex_unlock(&t->mu);
    return NULL;
}

int64_t thocky_http_dl_async_start(const uint8_t *url, size_t url_len, const uint8_t *dest, size_t dest_len) {
    if (!url || !dest) return 0;
    ThockyAsyncDlTask *t = (ThockyAsyncDlTask *)calloc(1, sizeof(ThockyAsyncDlTask));
    if (!t) return 0;
    if (copy_path_cstr(url, url_len, t->url, sizeof(t->url)) != 0
        || copy_path_cstr(dest, dest_len, t->dest, sizeof(t->dest)) != 0
        || !url_is_https(t->url)) {
        free(t);
        return 0;
    }
    pthread_mutex_init(&t->mu, NULL);
    if (pthread_create(&t->thread, NULL, async_dl_thread, t) != 0) {
        pthread_mutex_destroy(&t->mu);
        free(t);
        return 0;
    }
    return (int64_t)(uintptr_t)t;
}

int32_t thocky_http_dl_async_poll(int64_t task) {
    if (task <= 0) return -1;
    ThockyAsyncDlTask *t = (ThockyAsyncDlTask *)(uintptr_t)task;
    pthread_mutex_lock(&t->mu);
    int32_t st = t->state;
    pthread_mutex_unlock(&t->mu);
    if (st == 0) return -2;
    pthread_join(t->thread, NULL);
    int32_t res = (st == 1) ? 0 : -1;
    pthread_mutex_destroy(&t->mu);
    free(t);
    return res;
}

// ── Best-Effort Foreground Active Window Detection (Hyprland / X11) ─────

static uint64_t g_app_cache_ms = 0;
static char     g_app_cache_val[128];

static void extract_json_class(const char *json, char *out, size_t cap) {
    out[0] = '\0';
    const char *k = strstr(json, "\"class\"");
    if (!k) k = strstr(json, "\"app_id\"");
    if (!k) return;
    const char *c = strchr(k, ':');
    if (!c) return;
    const char *q1 = strchr(c, '"');
    if (!q1) return;
    q1++;
    const char *q2 = strchr(q1, '"');
    if (!q2) return;
    size_t n = (size_t)(q2 - q1);
    if (n >= cap) n = cap - 1;
    memcpy(out, q1, n);
    out[n] = '\0';
}

int64_t thocky_active_window_app(uint8_t *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return 0;
    uint64_t now = mono_ms();
    if (g_app_cache_ms > 0 && now >= g_app_cache_ms && (now - g_app_cache_ms) < 1000u) {
        size_t l = strlen(g_app_cache_val);
        if (l > out_cap) l = out_cap;
        if (l > 0) memcpy(out_buf, g_app_cache_val, l);
        return (int64_t)l;
    }
    g_app_cache_ms = now;
    g_app_cache_val[0] = '\0';

    uint8_t raw[1024];
    size_t got = 0;
    if (getenv("HYPRLAND_INSTANCE_SIGNATURE") != NULL) {
        char *argv[] = { "hyprctl", "activewindow", "-j", NULL };
        if (run_http_capture(argv, raw, sizeof(raw) - 1, &got) == 0 && got > 0) {
            raw[got] = '\0';
            extract_json_class((const char *)raw, g_app_cache_val, sizeof(g_app_cache_val));
        }
    } else if (getenv("DISPLAY") != NULL) {
        char *argv[] = { "xdotool", "getactivewindow", "getwindowclassname", NULL };
        if (run_http_capture(argv, raw, sizeof(raw) - 1, &got) == 0 && got > 0) {
            raw[got] = '\0';
            while (got > 0 && (raw[got - 1] == '\n' || raw[got - 1] == '\r')) raw[--got] = '\0';
            snprintf(g_app_cache_val, sizeof(g_app_cache_val), "%s", (const char *)raw);
        }
    }
    size_t l = strlen(g_app_cache_val);
    if (l > out_cap) l = out_cap;
    if (l > 0) memcpy(out_buf, g_app_cache_val, l);
    return (int64_t)l;
}

int64_t thocky_evdev_enumerate(uint8_t *out_buf, size_t out_cap) {
    (void)out_buf;
    (void)out_cap;
    return -1; // Linux scans /dev/input/by-id directly in Blood (device_io.blood)
}

int64_t thocky_evdev_open(const uint8_t *path, size_t path_len) {
    char cpath[512];
    if (copy_path_cstr(path, path_len, cpath, sizeof(cpath)) != 0) return 0;
    int fd = open(cpath, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) {
        g_mf_last_err = errno;
        return 0;
    }
    return (int64_t)fd + 1;
}

void thocky_evdev_close(int64_t handle) {
    if (handle > 0) {
        close((int)(handle - 1));
    }
}

int32_t thocky_evdev_poll_read(int64_t handle, uint8_t *out_frames, size_t out_cap) {
    if (handle <= 0 || !out_frames || out_cap < 24) return -1;
    int fd = (int)(handle - 1);

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, 0);
    if (pr < 0) return -1;
    if (pr == 0) return 0;
    if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) return -1;
    if (!(pfd.revents & POLLIN)) return 0;

    size_t total = 0;
    for (int reads = 0; reads < 32 && total + 24 <= out_cap; reads++) {
        ssize_t n = read(fd, out_frames + total, 24);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            return -1;
        }
        if (n == 0) return -1;
        if (n == 24) {
            total += 24;
        }
    }
    return (int32_t)total;
}
