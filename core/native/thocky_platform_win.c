// Thocky Windows native platform implementation (zero external DLLs).
// Links only standard Windows system libraries:
//   hid.lib, setupapi.lib, user32.lib, advapi32.lib, ole32.lib, kernel32.lib
//
// Full 1-to-1 parity with Linux:
//   1. VIA/Vial Raw HID discovery (SetupDi + HidD + HidP UsagePage 0xFF60, sorted)
//   2. Persistent overlapped HID session with Report ID framing & HidD_FlushQueue
//   3. Built-in virtual keyboard, media keys, 5-button mouse + wheel, & Unicode SendInput
//   4. Offline RP2040/macropad key-press & wheel monitor via Win32 Raw Input (RIDEV_INPUTSINK)
//   5. Live background daemon lifecycle (named Mutex, hidden console detach, windowless CreateProcessW)
//   6. Native login autostart (HKCU\Software\Microsoft\Windows\CurrentVersion\Run)
//   7. Native Start Menu launcher shortcut (%APPDATA%\...\Start Menu\Programs\Thocky.lnk via COM IShellLinkW)
//   8. GUI PID liveness check via OpenProcess + QueryFullProcessImageNameW
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef COBJMACROS
#define COBJMACROS
#endif

#include "thocky_platform.h"
#include "thocky_sha256.h"
#include "thocky_lzma.h"

#include <windows.h>
#include <winhttp.h>
#include <objbase.h>
#include <shobjidl.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <hidpi.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef KEYEVENTF_EXTENDEDKEY
#define KEYEVENTF_EXTENDEDKEY 0x0001
#endif
#ifndef KEYEVENTF_KEYUP
#define KEYEVENTF_KEYUP 0x0002
#endif
#ifndef KEYEVENTF_UNICODE
#define KEYEVENTF_UNICODE 0x0004
#endif
#ifndef MAPVK_VK_TO_VSC
#define MAPVK_VK_TO_VSC 0
#endif
#ifndef WHEEL_DELTA
#define WHEEL_DELTA 120
#endif
#ifndef MOUSEEVENTF_XDOWN
#define MOUSEEVENTF_XDOWN 0x0080
#endif
#ifndef MOUSEEVENTF_XUP
#define MOUSEEVENTF_XUP 0x0100
#endif
#ifndef XBUTTON1
#define XBUTTON1 0x0001
#endif
#ifndef XBUTTON2
#define XBUTTON2 0x0002
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif
#ifndef RIDEV_INPUTSINK
#define RIDEV_INPUTSINK 0x00000100
#endif
#ifndef RI_KEY_BREAK
#define RI_KEY_BREAK 0x0001
#endif
#ifndef RI_KEY_E0
#define RI_KEY_E0 0x0002
#endif
#ifndef RI_MOUSE_WHEEL
#define RI_MOUSE_WHEEL 0x0400
#endif
#ifndef CREATE_NO_WINDOW
#define CREATE_NO_WINDOW 0x08000000
#endif
#ifndef DETACHED_PROCESS
#define DETACHED_PROCESS 0x00000008
#endif
#ifndef CREATE_NEW_PROCESS_GROUP
#define CREATE_NEW_PROCESS_GROUP 0x00000200
#endif

#if defined(_MSC_VER) && !defined(__clang__)
static __declspec(thread) int32_t g_mf_last_err = 0;
#else
static _Thread_local int32_t g_mf_last_err = 0;
#endif

int32_t thocky_last_error(void) {
    return g_mf_last_err;
}

static bool is_known_vendor(uint16_t vid) {
    return vid == 0x239Au || vid == 0x2886u || vid == 0x2E8Au
        || vid == 0xFEEDu || vid == 0x3434u || vid == 0xCB10u;
}

static void sanitize_field(char *s) {
    for (char *p = s; *p; p++) {
        if (*p == '\t' || *p == '\n' || *p == '\r') *p = ' ';
    }
}

static int utf8_to_wide(const uint8_t *src, size_t len, wchar_t *dst, int dst_cap) {
    if (!src || len == 0 || dst_cap <= 1) return 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, (const char *)src, (int)len, dst, dst_cap - 1);
    if (n <= 0) return 0;
    dst[n] = L'\0';
    return n;
}

static int wide_to_utf8(const wchar_t *src, char *dst, int dst_cap) {
    if (!src || dst_cap <= 1) return 0;
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, dst_cap, NULL, NULL);
    if (n <= 0) {
        dst[0] = '\0';
        return 0;
    }
    return n - 1;
}

static bool wcs_contains_ascii_ci(const wchar_t *hay, const char *needle) {
    if (!hay || !needle || !*needle) return false;
    size_t nlen = strlen(needle);
    for (const wchar_t *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] != L'\0') {
            wchar_t a = p[i];
            if (a >= L'A' && a <= L'Z') a = (wchar_t)(a + 32);
            wchar_t b = (wchar_t)(unsigned char)needle[i];
            if (b >= L'A' && b <= L'Z') b = (wchar_t)(b + 32);
            if (a != b) break;
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool wcs_equals_ci(const wchar_t *a, const wchar_t *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        wchar_t ca = *a++;
        wchar_t cb = *b++;
        if (ca >= L'A' && ca <= L'Z') ca = (wchar_t)(ca + 32);
        if (cb >= L'A' && cb <= L'Z') cb = (wchar_t)(cb + 32);
        if (ca != cb) return false;
    }
    return *a == L'\0' && *b == L'\0';
}

typedef struct WinHidRecSort {
    int   prio;
    char *line;
} WinHidRecSort;

static int cmp_win_hid_rec(const void *a, const void *b) {
    const WinHidRecSort *ra = (const WinHidRecSort *)a;
    const WinHidRecSort *rb = (const WinHidRecSort *)b;
    if (ra->prio != rb->prio) return (rb->prio - ra->prio);
    return strcmp(ra->line, rb->line);
}

// ── Windows HID Enumeration & Persistent Overlapped Session ─────────────

typedef struct ThockyWinHid {
    HANDLE  h;
    HANDLE  ev_read;
    HANDLE  ev_write;
    USHORT  in_report_len;
    USHORT  out_report_len;
    uint8_t read_buf[256];
    uint8_t write_buf[256];
} ThockyWinHid;

int64_t thocky_hid_enumerate(uint8_t *out_buf, size_t out_cap) {
    g_mf_last_err = 0;
    if (!out_buf || out_cap == 0) return 0;

    GUID hid_guid;
    HidD_GetHidGuid(&hid_guid);

    HDEVINFO dev_info = SetupDiGetClassDevsW(
        &hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
    );
    if (dev_info == INVALID_HANDLE_VALUE) {
        g_mf_last_err = (int32_t)GetLastError();
        return 0;
    }

    WinHidRecSort records[256];
    size_t rec_count = 0;

    SP_DEVICE_INTERFACE_DATA if_data;
    memset(&if_data, 0, sizeof(if_data));
    if_data.cbSize = sizeof(SP_DEVICE_INTERFACE_DATA);

    for (DWORD idx = 0;
         SetupDiEnumDeviceInterfaces(dev_info, NULL, &hid_guid, idx, &if_data) && rec_count < 256;
         idx++)
    {
        DWORD req_size = 0;
        SetupDiGetDeviceInterfaceDetailW(dev_info, &if_data, NULL, 0, &req_size, NULL);
        if (req_size == 0 || req_size > 8192) continue;

        SP_DEVICE_INTERFACE_DETAIL_DATA_W *detail =
            (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)malloc(req_size);
        if (!detail) continue;
        memset(detail, 0, req_size);
        detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);

        if (!SetupDiGetDeviceInterfaceDetailW(dev_info, &if_data, detail, req_size, NULL, NULL)) {
            free(detail);
            continue;
        }

        // Open with 0 desired access first so we can query HID attributes/caps without blocking.
        HANDLE qh = CreateFileW(
            detail->DevicePath,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL,
            OPEN_EXISTING,
            0,
            NULL
        );
        if (qh == INVALID_HANDLE_VALUE) {
            free(detail);
            continue;
        }

        HIDD_ATTRIBUTES attrs;
        memset(&attrs, 0, sizeof(attrs));
        attrs.Size = sizeof(HIDD_ATTRIBUTES);
        bool have_attrs = HidD_GetAttributes(qh, &attrs) ? true : false;

        uint16_t vid = have_attrs ? (uint16_t)attrs.VendorID : 0u;
        uint16_t pid = have_attrs ? (uint16_t)attrs.ProductID : 0u;

        int via_prio = 0;
        PHIDP_PREPARSED_DATA ppd = NULL;
        if (HidD_GetPreparsedData(qh, &ppd) && ppd) {
            HIDP_CAPS caps;
            memset(&caps, 0, sizeof(caps));
            if (HidP_GetCaps(ppd, &caps) == HIDP_STATUS_SUCCESS) {
                if (caps.UsagePage == 0xFF60u && caps.Usage == 0x61u) {
                    via_prio = 2;
                } else if (caps.UsagePage == 0xFF60u) {
                    via_prio = 1;
                }
            }
            HidD_FreePreparsedData(ppd);
        }

        if (via_prio > 0) {
            wchar_t prod_w[256];
            memset(prod_w, 0, sizeof(prod_w));
            char prod_utf8[512];
            if (HidD_GetProductString(qh, prod_w, sizeof(prod_w)) && prod_w[0] != L'\0') {
                prod_w[255] = L'\0';
                wide_to_utf8(prod_w, prod_utf8, (int)sizeof(prod_utf8));
            } else {
                snprintf(prod_utf8, sizeof(prod_utf8), "HID %04X:%04X", (unsigned)vid, (unsigned)pid);
            }
            sanitize_field(prod_utf8);

            HANDLE rw = CreateFileW(
                detail->DevicePath,
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                NULL,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                NULL
            );
            int acc = 0;
            if (rw != INVALID_HANDLE_VALUE) {
                acc = 1;
                CloseHandle(rw);
            }

            char path_utf8[1024];
            if (wide_to_utf8(detail->DevicePath, path_utf8, (int)sizeof(path_utf8)) > 0) {
                sanitize_field(path_utf8);
                char rec[2048];
                int n = snprintf(
                    rec, sizeof(rec),
                    "%s\t%04X\t%04X\t%d\t%d\t%s\n",
                    path_utf8, (unsigned)vid, (unsigned)pid, 1, acc, prod_utf8
                );
                if (n > 0) {
                    char *dup = (char *)malloc((size_t)n + 1);
                    if (dup) {
                        memcpy(dup, rec, (size_t)n + 1);
                        records[rec_count].prio = via_prio;
                        records[rec_count].line = dup;
                        rec_count++;
                    }
                }
            }
        }

        CloseHandle(qh);
        free(detail);
    }

    SetupDiDestroyDeviceInfoList(dev_info);

    if (rec_count > 1) {
        qsort(records, rec_count, sizeof(WinHidRecSort), cmp_win_hid_rec);
    }
    size_t pos = 0;
    for (size_t i = 0; i < rec_count; i++) {
        size_t n = strlen(records[i].line);
        if (pos + n <= out_cap) {
            memcpy(out_buf + pos, records[i].line, n);
            pos += n;
        }
        free(records[i].line);
    }
    return (int64_t)pos;
}

int64_t thocky_hid_open(const uint8_t *path, size_t path_len) {
    wchar_t wpath[1024];
    if (utf8_to_wide(path, path_len, wpath, 1024) <= 0) {
        g_mf_last_err = ERROR_INVALID_PARAMETER;
        return 0;
    }

    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        g_mf_last_err = (int32_t)GetLastError();
        return 0;
    }

    USHORT in_len = 33u;
    USHORT out_len = 33u;
    PHIDP_PREPARSED_DATA ppd = NULL;
    if (HidD_GetPreparsedData(h, &ppd) && ppd) {
        HIDP_CAPS caps;
        memset(&caps, 0, sizeof(caps));
        if (HidP_GetCaps(ppd, &caps) == HIDP_STATUS_SUCCESS) {
            if (caps.InputReportByteLength >= 33u && caps.InputReportByteLength <= 256u) {
                in_len = caps.InputReportByteLength;
            }
            if (caps.OutputReportByteLength >= 33u && caps.OutputReportByteLength <= 256u) {
                out_len = caps.OutputReportByteLength;
            }
        }
        HidD_FreePreparsedData(ppd);
    }

    HANDLE ev_r = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_w = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev_r || !ev_w) {
        g_mf_last_err = (int32_t)GetLastError();
        if (ev_r) CloseHandle(ev_r);
        if (ev_w) CloseHandle(ev_w);
        CloseHandle(h);
        return 0;
    }

    ThockyWinHid *ctx = (ThockyWinHid *)calloc(1, sizeof(ThockyWinHid));
    if (!ctx) {
        g_mf_last_err = ERROR_OUTOFMEMORY;
        CloseHandle(ev_r);
        CloseHandle(ev_w);
        CloseHandle(h);
        return 0;
    }

    ctx->h = h;
    ctx->ev_read = ev_r;
    ctx->ev_write = ev_w;
    ctx->in_report_len = in_len;
    ctx->out_report_len = out_len;

    g_mf_last_err = 0;
    return (int64_t)(uintptr_t)ctx;
}

void thocky_hid_close(int64_t handle) {
    if (handle <= 0) return;
    ThockyWinHid *ctx = (ThockyWinHid *)(uintptr_t)handle;
    CancelIoEx(ctx->h, NULL);
    CloseHandle(ctx->ev_read);
    CloseHandle(ctx->ev_write);
    CloseHandle(ctx->h);
    free(ctx);
}

static bool is_win_disconnect_err(DWORD e) {
    return e == ERROR_DEVICE_NOT_CONNECTED
        || e == ERROR_GEN_FAILURE
        || e == ERROR_FILE_NOT_FOUND
        || e == ERROR_ACCESS_DENIED
        || e == ERROR_INVALID_HANDLE
        || e == ERROR_BAD_COMMAND
        || e == ERROR_NOT_READY
        || e == ERROR_OPERATION_ABORTED;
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
        g_mf_last_err = ERROR_INVALID_PARAMETER;
        return THOCKY_HID_ERR_DISCONNECT;
    }
    ThockyWinHid *ctx = (ThockyWinHid *)(uintptr_t)handle;
    uint8_t cmd = req[0];

    HidD_FlushQueue(ctx->h);

    memset(ctx->write_buf, 0, ctx->out_report_len);
    size_t copy_req = req_len < 32 ? req_len : 32;
    memcpy(ctx->write_buf + 1, req, copy_req);

    ResetEvent(ctx->ev_write);
    OVERLAPPED ovw;
    memset(&ovw, 0, sizeof(ovw));
    ovw.hEvent = ctx->ev_write;

    DWORD written = 0;
    BOOL wok = WriteFile(ctx->h, ctx->write_buf, (DWORD)ctx->out_report_len, &written, &ovw);
    if (!wok) {
        DWORD we = GetLastError();
        if (we == ERROR_IO_PENDING) {
            DWORD wr = WaitForSingleObject(ctx->ev_write, timeout_ms);
            if (wr == WAIT_TIMEOUT) {
                CancelIoEx(ctx->h, &ovw);
                GetOverlappedResult(ctx->h, &ovw, &written, TRUE);
                g_mf_last_err = ERROR_TIMEOUT;
                return THOCKY_HID_ERR_TIMEOUT;
            }
            if (wr != WAIT_OBJECT_0 || !GetOverlappedResult(ctx->h, &ovw, &written, FALSE)) {
                DWORD ge = GetLastError();
                g_mf_last_err = (int32_t)ge;
                return is_win_disconnect_err(ge) ? THOCKY_HID_ERR_DISCONNECT : THOCKY_HID_ERR_TRANSIENT;
            }
        } else {
            g_mf_last_err = (int32_t)we;
            return is_win_disconnect_err(we) ? THOCKY_HID_ERR_DISCONNECT : THOCKY_HID_ERR_TRANSIENT;
        }
    }

    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeout_ms;

    for (;;) {
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            g_mf_last_err = ERROR_TIMEOUT;
            return THOCKY_HID_ERR_TIMEOUT;
        }
        ULONGLONG rem = deadline - now;
        DWORD wait_ms = rem > 10000ULL ? 10000u : (DWORD)rem;

        ResetEvent(ctx->ev_read);
        OVERLAPPED ovr;
        memset(&ovr, 0, sizeof(ovr));
        ovr.hEvent = ctx->ev_read;

        DWORD got = 0;
        BOOL rok = ReadFile(ctx->h, ctx->read_buf, (DWORD)ctx->in_report_len, &got, &ovr);
        if (!rok) {
            DWORD re = GetLastError();
            if (re == ERROR_IO_PENDING) {
                DWORD wr = WaitForSingleObject(ctx->ev_read, wait_ms);
                if (wr == WAIT_TIMEOUT) {
                    CancelIoEx(ctx->h, &ovr);
                    GetOverlappedResult(ctx->h, &ovr, &got, TRUE);
                    g_mf_last_err = ERROR_TIMEOUT;
                    return THOCKY_HID_ERR_TIMEOUT;
                }
                if (wr != WAIT_OBJECT_0 || !GetOverlappedResult(ctx->h, &ovr, &got, FALSE)) {
                    DWORD ge = GetLastError();
                    g_mf_last_err = (int32_t)ge;
                    return is_win_disconnect_err(ge) ? THOCKY_HID_ERR_DISCONNECT : THOCKY_HID_ERR_TRANSIENT;
                }
            } else {
                g_mf_last_err = (int32_t)re;
                return is_win_disconnect_err(re) ? THOCKY_HID_ERR_DISCONNECT : THOCKY_HID_ERR_TRANSIENT;
            }
        }

        // Windows HID ReadFile always prepends the 1-byte Report ID at read_buf[0].
        if (got <= 1) continue;
        size_t payload_n = (size_t)(got - 1);
        size_t copy_n = payload_n < 32 ? payload_n : 32;
        memset(resp, 0, 32);
        memcpy(resp, ctx->read_buf + 1, copy_n);

        if (cmd == 0xFEu || resp[0] == cmd || resp[0] == 0xFFu) {
            g_mf_last_err = 0;
            return (int32_t)copy_n;
        }
    }
}

// ── Built-in Windows Win32 SendInput Virtual Keyboard + Mouse ───────────

int32_t thocky_vinput_is_ready(void) {
    return 1; // Win32 SendInput works natively without drivers or elevation.
}

int64_t thocky_vinput_open(void) {
    g_mf_last_err = 0;
    return 1;
}

void thocky_vinput_close(int64_t handle) {
    (void)handle;
}

typedef struct WinKeyMap {
    WORD  vk;
    bool  extended;
} WinKeyMap;

static bool evdev_to_win_vk(uint16_t ev, WinKeyMap *out) {
    out->vk = 0;
    out->extended = false;
    switch (ev) {
        case 1:   out->vk = VK_ESCAPE; return true;
        case 2:   out->vk = '1'; return true;
        case 3:   out->vk = '2'; return true;
        case 4:   out->vk = '3'; return true;
        case 5:   out->vk = '4'; return true;
        case 6:   out->vk = '5'; return true;
        case 7:   out->vk = '6'; return true;
        case 8:   out->vk = '7'; return true;
        case 9:   out->vk = '8'; return true;
        case 10:  out->vk = '9'; return true;
        case 11:  out->vk = '0'; return true;
        case 12:  out->vk = VK_OEM_MINUS; return true;
        case 13:  out->vk = VK_OEM_PLUS; return true;
        case 14:  out->vk = VK_BACK; return true;
        case 15:  out->vk = VK_TAB; return true;
        case 16:  out->vk = 'Q'; return true;
        case 17:  out->vk = 'W'; return true;
        case 18:  out->vk = 'E'; return true;
        case 19:  out->vk = 'R'; return true;
        case 20:  out->vk = 'T'; return true;
        case 21:  out->vk = 'Y'; return true;
        case 22:  out->vk = 'U'; return true;
        case 23:  out->vk = 'I'; return true;
        case 24:  out->vk = 'O'; return true;
        case 25:  out->vk = 'P'; return true;
        case 26:  out->vk = VK_OEM_4; return true; // [
        case 27:  out->vk = VK_OEM_6; return true; // ]
        case 28:  out->vk = VK_RETURN; return true;
        case 29:  out->vk = VK_LCONTROL; return true;
        case 30:  out->vk = 'A'; return true;
        case 31:  out->vk = 'S'; return true;
        case 32:  out->vk = 'D'; return true;
        case 33:  out->vk = 'F'; return true;
        case 34:  out->vk = 'G'; return true;
        case 35:  out->vk = 'H'; return true;
        case 36:  out->vk = 'J'; return true;
        case 37:  out->vk = 'K'; return true;
        case 38:  out->vk = 'L'; return true;
        case 39:  out->vk = VK_OEM_1; return true; // ;
        case 40:  out->vk = VK_OEM_7; return true; // '
        case 41:  out->vk = VK_OEM_3; return true; // `
        case 42:  out->vk = VK_LSHIFT; return true;
        case 43:  out->vk = VK_OEM_5; return true; // backslash
        case 44:  out->vk = 'Z'; return true;
        case 45:  out->vk = 'X'; return true;
        case 46:  out->vk = 'C'; return true;
        case 47:  out->vk = 'V'; return true;
        case 48:  out->vk = 'B'; return true;
        case 49:  out->vk = 'N'; return true;
        case 50:  out->vk = 'M'; return true;
        case 51:  out->vk = VK_OEM_COMMA; return true;
        case 52:  out->vk = VK_OEM_PERIOD; return true;
        case 53:  out->vk = VK_OEM_2; return true; // /
        case 54:  out->vk = VK_RSHIFT; return true;
        case 55:  out->vk = VK_MULTIPLY; return true;
        case 56:  out->vk = VK_LMENU; return true;
        case 57:  out->vk = VK_SPACE; return true;
        case 58:  out->vk = VK_CAPITAL; return true;
        case 59:  out->vk = VK_F1; return true;
        case 60:  out->vk = VK_F2; return true;
        case 61:  out->vk = VK_F3; return true;
        case 62:  out->vk = VK_F4; return true;
        case 63:  out->vk = VK_F5; return true;
        case 64:  out->vk = VK_F6; return true;
        case 65:  out->vk = VK_F7; return true;
        case 66:  out->vk = VK_F8; return true;
        case 67:  out->vk = VK_F9; return true;
        case 68:  out->vk = VK_F10; return true;
        case 69:  out->vk = VK_NUMLOCK; out->extended = true; return true;
        case 71:  out->vk = VK_NUMPAD7; return true;
        case 72:  out->vk = VK_NUMPAD8; return true;
        case 73:  out->vk = VK_NUMPAD9; return true;
        case 74:  out->vk = VK_SUBTRACT; return true;
        case 75:  out->vk = VK_NUMPAD4; return true;
        case 76:  out->vk = VK_NUMPAD5; return true;
        case 77:  out->vk = VK_NUMPAD6; return true;
        case 78:  out->vk = VK_ADD; return true;
        case 79:  out->vk = VK_NUMPAD1; return true;
        case 80:  out->vk = VK_NUMPAD2; return true;
        case 81:  out->vk = VK_NUMPAD3; return true;
        case 82:  out->vk = VK_NUMPAD0; return true;
        case 83:  out->vk = VK_DECIMAL; return true;
        case 87:  out->vk = VK_F11; return true;
        case 88:  out->vk = VK_F12; return true;
        case 96:  out->vk = VK_RETURN; out->extended = true; return true;
        case 97:  out->vk = VK_RCONTROL; out->extended = true; return true;
        case 98:  out->vk = VK_DIVIDE; out->extended = true; return true;
        case 99:  out->vk = VK_SNAPSHOT; out->extended = true; return true;
        case 100: out->vk = VK_RMENU; out->extended = true; return true;
        case 102: out->vk = VK_HOME; out->extended = true; return true;
        case 103: out->vk = VK_UP; out->extended = true; return true;
        case 104: out->vk = VK_PRIOR; out->extended = true; return true;
        case 105: out->vk = VK_LEFT; out->extended = true; return true;
        case 106: out->vk = VK_RIGHT; out->extended = true; return true;
        case 107: out->vk = VK_END; out->extended = true; return true;
        case 108: out->vk = VK_DOWN; out->extended = true; return true;
        case 109: out->vk = VK_NEXT; out->extended = true; return true;
        case 110: out->vk = VK_INSERT; out->extended = true; return true;
        case 111: out->vk = VK_DELETE; out->extended = true; return true;
        case 113: out->vk = VK_VOLUME_MUTE; out->extended = true; return true;
        case 114: out->vk = VK_VOLUME_DOWN; out->extended = true; return true;
        case 115: out->vk = VK_VOLUME_UP; out->extended = true; return true;
        case 125: out->vk = VK_LWIN; out->extended = true; return true;
        case 126: out->vk = VK_RWIN; out->extended = true; return true;
        case 163: out->vk = VK_MEDIA_NEXT_TRACK; out->extended = true; return true;
        case 164: out->vk = VK_MEDIA_PLAY_PAUSE; out->extended = true; return true;
        case 165: out->vk = VK_MEDIA_PREV_TRACK; out->extended = true; return true;
        case 166: out->vk = VK_MEDIA_STOP; out->extended = true; return true;
        case 168: out->vk = VK_MEDIA_PREV_TRACK; out->extended = true; return true; // Rewind
        case 183: out->vk = VK_F13; return true;
        case 184: out->vk = VK_F14; return true;
        case 185: out->vk = VK_F15; return true;
        case 186: out->vk = VK_F16; return true;
        case 208: out->vk = VK_MEDIA_NEXT_TRACK; out->extended = true; return true; // Fast Forward
        default:  return false;
    }
}

int32_t thocky_vinput_key(int64_t handle, uint16_t evdev_code, int32_t pressed) {
    if (handle <= 0) {
        g_mf_last_err = ERROR_INVALID_HANDLE;
        return -1;
    }

    // Handle Linux BTN_LEFT(272), BTN_RIGHT(273), BTN_MIDDLE(274), BTN_SIDE(275), BTN_EXTRA(276).
    if (evdev_code >= 272u && evdev_code <= 276u) {
        INPUT in;
        memset(&in, 0, sizeof(in));
        in.type = INPUT_MOUSE;
        if (evdev_code == 272u) {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
        } else if (evdev_code == 273u) {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
        } else if (evdev_code == 274u) {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
        } else if (evdev_code == 275u) {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_XDOWN : MOUSEEVENTF_XUP;
            in.mi.mouseData = XBUTTON1;
        } else {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_XDOWN : MOUSEEVENTF_XUP;
            in.mi.mouseData = XBUTTON2;
        }
        if (SendInput(1, &in, sizeof(INPUT)) == 0) {
            g_mf_last_err = (int32_t)GetLastError();
            return -1;
        }
        return 0;
    }

    WinKeyMap km;
    if (!evdev_to_win_vk(evdev_code, &km)) {
        return 0;
    }

    INPUT in;
    memset(&in, 0, sizeof(in));
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = km.vk;
    in.ki.wScan = (WORD)MapVirtualKeyW(km.vk, MAPVK_VK_TO_VSC);
    in.ki.dwFlags = (km.extended ? KEYEVENTF_EXTENDEDKEY : 0u)
                  | (pressed ? 0u : KEYEVENTF_KEYUP);

    if (SendInput(1, &in, sizeof(INPUT)) == 0) {
        g_mf_last_err = (int32_t)GetLastError();
        return -1;
    }
    return 0;
}

int32_t thocky_vinput_mouse_move(int64_t handle, int32_t dx, int32_t dy, int32_t wheel) {
    if (handle <= 0) {
        g_mf_last_err = ERROR_INVALID_HANDLE;
        return -1;
    }
    INPUT ins[2];
    UINT count = 0;
    if (dx != 0 || dy != 0) {
        memset(&ins[count], 0, sizeof(INPUT));
        ins[count].type = INPUT_MOUSE;
        ins[count].mi.dx = dx;
        ins[count].mi.dy = dy;
        ins[count].mi.dwFlags = MOUSEEVENTF_MOVE;
        count++;
    }
    if (wheel != 0) {
        memset(&ins[count], 0, sizeof(INPUT));
        ins[count].type = INPUT_MOUSE;
        ins[count].mi.mouseData = (DWORD)(wheel * WHEEL_DELTA);
        ins[count].mi.dwFlags = MOUSEEVENTF_WHEEL;
        count++;
    }
    if (count == 0) return 0;
    if (SendInput(count, ins, sizeof(INPUT)) == 0) {
        g_mf_last_err = (int32_t)GetLastError();
        return -1;
    }
    return 0;
}

int32_t thocky_vinput_type_text(int64_t handle, const uint8_t *utf8, size_t utf8_len) {
    if (handle <= 0) {
        g_mf_last_err = ERROR_INVALID_HANDLE;
        return THOCKY_VINPUT_TYPE_ERR;
    }
    if (!utf8 || utf8_len == 0) return THOCKY_VINPUT_TYPE_OK;

    int wlen = MultiByteToWideChar(CP_UTF8, 0, (const char *)utf8, (int)utf8_len, NULL, 0);
    if (wlen <= 0) return THOCKY_VINPUT_TYPE_OK;

    wchar_t *wbuf = (wchar_t *)malloc((size_t)(wlen + 1) * sizeof(wchar_t));
    if (!wbuf) {
        g_mf_last_err = ERROR_OUTOFMEMORY;
        return THOCKY_VINPUT_TYPE_ERR;
    }
    MultiByteToWideChar(CP_UTF8, 0, (const char *)utf8, (int)utf8_len, wbuf, wlen);

    for (int i = 0; i < wlen; i++) {
        wchar_t ch = wbuf[i];
        INPUT pair[2];
        memset(pair, 0, sizeof(pair));
        if (ch == L'\n') {
            pair[0].type = INPUT_KEYBOARD;
            pair[0].ki.wVk = VK_RETURN;
            pair[0].ki.wScan = (WORD)MapVirtualKeyW(VK_RETURN, MAPVK_VK_TO_VSC);
            pair[1].type = INPUT_KEYBOARD;
            pair[1].ki.wVk = VK_RETURN;
            pair[1].ki.wScan = pair[0].ki.wScan;
            pair[1].ki.dwFlags = KEYEVENTF_KEYUP;
        } else if (ch == L'\t') {
            pair[0].type = INPUT_KEYBOARD;
            pair[0].ki.wVk = VK_TAB;
            pair[0].ki.wScan = (WORD)MapVirtualKeyW(VK_TAB, MAPVK_VK_TO_VSC);
            pair[1].type = INPUT_KEYBOARD;
            pair[1].ki.wVk = VK_TAB;
            pair[1].ki.wScan = pair[0].ki.wScan;
            pair[1].ki.dwFlags = KEYEVENTF_KEYUP;
        } else if (ch == L'\r') {
            continue;
        } else {
            pair[0].type = INPUT_KEYBOARD;
            pair[0].ki.wScan = (WORD)ch;
            pair[0].ki.dwFlags = KEYEVENTF_UNICODE;
            pair[1].type = INPUT_KEYBOARD;
            pair[1].ki.wScan = (WORD)ch;
            pair[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        }
        if (SendInput(2, pair, sizeof(INPUT)) == 0) {
            g_mf_last_err = (int32_t)GetLastError();
            free(wbuf);
            return THOCKY_VINPUT_TYPE_ERR;
        }
        Sleep(2);
    }

    free(wbuf);
    return THOCKY_VINPUT_TYPE_OK;
}

// ── Access Check & GUI PID Liveness ─────────────────────────────────────

int32_t thocky_check_access(const uint8_t *path, size_t path_len, int32_t write_mode) {
    wchar_t wpath[1024];
    if (utf8_to_wide(path, path_len, wpath, 1024) <= 0) return 0;

    DWORD access_mask = write_mode ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_READ;
    HANDLE h = CreateFileW(
        wpath,
        access_mask,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return 1;
    }
    return 0;
}

int32_t thocky_is_gui_pid_alive(uint32_t pid) {
    if (pid == 0 || pid == (uint32_t)GetCurrentProcessId()) return 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (!h) return 0;

    DWORD exit_code = 0;
    bool alive = GetExitCodeProcess(h, &exit_code) && exit_code == STILL_ACTIVE;
    if (alive) {
        wchar_t img[1024];
        DWORD img_len = 1024;
        if (QueryFullProcessImageNameW(h, 0, img, &img_len)) {
            if (!wcs_contains_ascii_ci(img, "thocky")) {
                alive = false;
            }
        }
    }
    CloseHandle(h);
    return alive ? 1 : 0;
}

// ── Windows Registry Run Autostart ──────────────────────────────────────

static const wchar_t *kRunKeyPath = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const wchar_t *kRunValName = L"ThockyDaemon";

int32_t thocky_autostart_get(void) {
    HKEY key = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunKeyPath, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) {
        return 0;
    }
    DWORD type = 0;
    DWORD sz = 0;
    LSTATUS st = RegQueryValueExW(key, kRunValName, NULL, &type, NULL, &sz);
    RegCloseKey(key);
    return (st == ERROR_SUCCESS && type == REG_SZ && sz > sizeof(wchar_t)) ? 1 : 0;
}

int32_t thocky_autostart_set(int32_t enabled, const uint8_t *exe_utf8, size_t exe_len) {
    HKEY key = NULL;
    if (RegCreateKeyExW(
            HKEY_CURRENT_USER, kRunKeyPath, 0, NULL, 0,
            KEY_SET_VALUE, NULL, &key, NULL) != ERROR_SUCCESS)
    {
        return 0;
    }
    LSTATUS st;
    if (!enabled) {
        st = RegDeleteValueW(key, kRunValName);
        RegCloseKey(key);
        return (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) ? 1 : 0;
    }

    wchar_t wexe[1024];
    if (utf8_to_wide(exe_utf8, exe_len, wexe, 1024) <= 0) {
        RegCloseKey(key);
        return 0;
    }
    wchar_t cmd[1100];
    int n = swprintf(cmd, 1100, L"\"%ls\" --daemon", wexe);
    if (n <= 0 || n >= 1100) {
        RegCloseKey(key);
        return 0;
    }
    DWORD bytes = (DWORD)((size_t)(n + 1) * sizeof(wchar_t));
    st = RegSetValueExW(key, kRunValName, 0, REG_SZ, (const BYTE *)cmd, bytes);
    RegCloseKey(key);
    return (st == ERROR_SUCCESS) ? 1 : 0;
}

// ── Windows Start Menu Shortcut (.lnk via COM IShellLinkW) ──────────────

static const GUID MF_CLSID_ShellLink = {
    0x00021401u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};
static const GUID THOCKY_IID_IShellLinkW = {
    0x000214F9u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};
static const GUID THOCKY_IID_IPersistFile = {
    0x0000010Bu, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 }
};

int32_t thocky_desktop_integrate(const uint8_t *exe_utf8, size_t exe_len) {
    wchar_t wexe[1024];
    if (utf8_to_wide(exe_utf8, exe_len, wexe, 1024) <= 0) return 0;

    wchar_t appdata[1024];
    DWORD alen = GetEnvironmentVariableW(L"APPDATA", appdata, 1024);
    if (alen == 0 || alen >= 900) return 0;

    wchar_t lnk_path[1200];
    int n = swprintf(
        lnk_path, 1200,
        L"%ls\\Microsoft\\Windows\\Start Menu\\Programs\\Thocky.lnk",
        appdata
    );
    if (n <= 0 || n >= 1200) return 0;

    HRESULT hr_init = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    bool should_uninit = (hr_init == S_OK || hr_init == S_FALSE);

    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(
        &MF_CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &THOCKY_IID_IShellLinkW, (void **)&sl
    );
    int32_t ok = 0;
    if (SUCCEEDED(hr) && sl) {
        IShellLinkW_SetPath(sl, wexe);
        IShellLinkW_SetDescription(sl, L"Thocky — Native VIA & Vial Studio");
        IShellLinkW_SetIconLocation(sl, wexe, 0);

        // Set working directory to the executable's parent directory so relative paths never hit System32.
        wchar_t wdir[1024];
        wcsncpy(wdir, wexe, 1023);
        wdir[1023] = L'\0';
        wchar_t *last_sep = wcsrchr(wdir, L'\\');
        if (!last_sep) last_sep = wcsrchr(wdir, L'/');
        if (last_sep && last_sep > wdir) {
            *last_sep = L'\0';
            IShellLinkW_SetWorkingDirectory(sl, wdir);
        }

        IPersistFile *pf = NULL;
        if (SUCCEEDED(IShellLinkW_QueryInterface(sl, &THOCKY_IID_IPersistFile, (void **)&pf)) && pf) {
            if (SUCCEEDED(IPersistFile_Save(pf, lnk_path, TRUE))) {
                ok = 1;
            }
            IPersistFile_Release(pf);
        }
        IShellLinkW_Release(sl);
    }

    if (should_uninit) {
        CoUninitialize();
    }
    return ok;
}

// ── Windows Background Daemon Lifecycle (Mutex + Windowless Spawn) ──────

static const wchar_t *kDaemonMutexName = L"Local\\ThockyDaemonRunning";
static const wchar_t *kDaemonStopName  = L"Local\\ThockyDaemonStop";

static HANDLE g_daemon_mutex = NULL;
static HANDLE g_daemon_stop  = NULL;

void thocky_detach_console_if_owned(void) {
    DWORD pids[2];
    if (GetConsoleProcessList(pids, 2) == 1) {
        FreeConsole();
    }
}

int32_t thocky_daemon_acquire_lock(void) {
    // If Windows auto-created a dedicated console window for this daemon process (not launched
    // interactively from an existing terminal), detach it so no black window stays on screen.
    thocky_detach_console_if_owned();

    HANDLE m = CreateMutexW(NULL, TRUE, kDaemonMutexName);
    if (!m) return 0;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(m);
        return 0;
    }
    g_daemon_mutex = m;
    g_daemon_stop = CreateEventW(NULL, TRUE, FALSE, kDaemonStopName);
    if (g_daemon_stop) {
        ResetEvent(g_daemon_stop);
    }
    return 1;
}

void thocky_daemon_release_lock(void) {
    if (g_daemon_stop) {
        CloseHandle(g_daemon_stop);
        g_daemon_stop = NULL;
    }
    if (g_daemon_mutex) {
        ReleaseMutex(g_daemon_mutex);
        CloseHandle(g_daemon_mutex);
        g_daemon_mutex = NULL;
    }
}

int32_t thocky_daemon_should_stop(void) {
    if (!g_daemon_stop) return 0;
    return (WaitForSingleObject(g_daemon_stop, 0) == WAIT_OBJECT_0) ? 1 : 0;
}

int32_t thocky_daemon_is_running(void) {
    HANDLE m = OpenMutexW(SYNCHRONIZE, FALSE, kDaemonMutexName);
    if (m) {
        CloseHandle(m);
        return 1;
    }
    return 0;
}

int32_t thocky_daemon_start(const uint8_t *exe_utf8, size_t exe_len) {
    if (thocky_daemon_is_running() == 1) {
        return 1;
    }
    wchar_t wexe[1024];
    if (utf8_to_wide(exe_utf8, exe_len, wexe, 1024) <= 0) return 0;

    wchar_t cmd[1100];
    int n = swprintf(cmd, 1100, L"\"%ls\" --daemon", wexe);
    if (n <= 0 || n >= 1100) return 0;

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));

    BOOL ok = CreateProcessW(
        wexe,
        cmd,
        NULL,
        NULL,
        FALSE,
        CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
        NULL,
        NULL,
        &si,
        &pi
    );
    if (!ok) {
        g_mf_last_err = (int32_t)GetLastError();
        return 0;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // Give the detached daemon a brief moment to acquire its mutex so probe_system_health sees it.
    for (int i = 0; i < 10; i++) {
        if (thocky_daemon_is_running() == 1) return 1;
        Sleep(20);
    }
    return 1;
}

int32_t thocky_daemon_stop(void) {
    HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, kDaemonStopName);
    if (ev) {
        SetEvent(ev);
        CloseHandle(ev);
        for (int i = 0; i < 10; i++) {
            if (thocky_daemon_is_running() == 0) break;
            Sleep(50);
        }
        return 1;
    }
    return 0;
}

static const wchar_t *kUninstallRegPath = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Thocky";

static void reg_set_sz(HKEY key, const wchar_t *name, const wchar_t *val) {
    DWORD bytes = (DWORD)((wcslen(val) + 1) * sizeof(wchar_t));
    RegSetValueExW(key, name, 0, REG_SZ, (const BYTE *)val, bytes);
}

static void reg_set_dword(HKEY key, const wchar_t *name, DWORD val) {
    RegSetValueExW(key, name, 0, REG_DWORD, (const BYTE *)&val, sizeof(DWORD));
}

int32_t thocky_register_uninstall(const uint8_t *exe_utf8, size_t exe_len, const uint8_t *ver_utf8, size_t ver_len) {
    wchar_t wexe[1024];
    wchar_t wver[128];
    if (utf8_to_wide(exe_utf8, exe_len, wexe, 1024) <= 0) return 0;
    if (utf8_to_wide(ver_utf8, ver_len, wver, 128) <= 0) {
        wcscpy(wver, L"0.4.0");
    }

    thocky_desktop_integrate(exe_utf8, exe_len);

    wchar_t wdir[1024];
    wcsncpy(wdir, wexe, 1023);
    wdir[1023] = L'\0';
    wchar_t *sep = wcsrchr(wdir, L'\\');
    if (!sep) sep = wcsrchr(wdir, L'/');
    if (sep && sep > wdir) *sep = L'\0';

    wchar_t uninst_cmd[1200];
    swprintf(uninst_cmd, 1200, L"\"%ls\" --uninstall", wexe);

    HKEY hkey = NULL;
    LONG rc = RegCreateKeyExW(
        HKEY_CURRENT_USER, kUninstallRegPath, 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &hkey, NULL
    );
    if (rc != ERROR_SUCCESS || !hkey) return 0;

    reg_set_sz(hkey, L"DisplayName", L"Thocky");
    reg_set_sz(hkey, L"DisplayVersion", wver);
    reg_set_sz(hkey, L"Publisher", L"Thocky Contributors");
    reg_set_sz(hkey, L"DisplayIcon", wexe);
    reg_set_sz(hkey, L"InstallLocation", wdir);
    reg_set_sz(hkey, L"UninstallString", uninst_cmd);
    reg_set_sz(hkey, L"URLInfoAbout", L"https://github.com/CodePlue/thocky");
    reg_set_sz(hkey, L"HelpLink", L"https://github.com/CodePlue/thocky/issues");
    reg_set_dword(hkey, L"NoModify", 1u);
    reg_set_dword(hkey, L"NoRepair", 1u);

    RegCloseKey(hkey);
    return 1;
}

int32_t thocky_unregister_uninstall(void) {
    thocky_daemon_stop();
    thocky_autostart_set(0, NULL, 0);
    RegDeleteTreeW(HKEY_CURRENT_USER, kUninstallRegPath);

    wchar_t appdata[1024];
    DWORD alen = GetEnvironmentVariableW(L"APPDATA", appdata, 1024);
    if (alen > 0 && alen < 900) {
        wchar_t lnk_path[1200];
        int n = swprintf(lnk_path, 1200, L"%ls\\Microsoft\\Windows\\Start Menu\\Programs\\Thocky.lnk", appdata);
        if (n > 0 && n < 1200) {
            DeleteFileW(lnk_path);
        }
    }
    return 1;
}

void thocky_cleanup_old_binary(void) {
    wchar_t cur[1024];
    DWORD n = GetModuleFileNameW(NULL, cur, 1020);
    if (n == 0 || n >= 1010) return;
    cur[n] = L'\0';
    wchar_t old_path[1040];
    swprintf(old_path, 1040, L"%ls.old", cur);
    DeleteFileW(old_path);
}

int32_t thocky_rollback_binary(void) {
    wchar_t cur[1024];
    DWORD n = GetModuleFileNameW(NULL, cur, 1020);
    if (n == 0 || n >= 1010) return -1;
    cur[n] = L'\0';
    wchar_t old_path[1040];
    swprintf(old_path, 1040, L"%ls.old", cur);
    if (GetFileAttributesW(old_path) == INVALID_FILE_ATTRIBUTES) return -1;
    wchar_t bad_path[1040];
    swprintf(bad_path, 1040, L"%ls.bad", cur);
    DeleteFileW(bad_path);
    if (!MoveFileExW(cur, bad_path, MOVEFILE_REPLACE_EXISTING)) {
        g_mf_last_err = (int32_t)GetLastError();
        return -1;
    }
    if (!MoveFileExW(old_path, cur, MOVEFILE_REPLACE_EXISTING)) {
        g_mf_last_err = (int32_t)GetLastError();
        MoveFileExW(bad_path, cur, MOVEFILE_REPLACE_EXISTING);
        return -1;
    }
    DeleteFileW(bad_path);
    return 0;
}

static const wchar_t *kGuiMutexName = L"Local\\ThockyGuiRunning";
static HANDLE g_gui_mutex = NULL;

static BOOL CALLBACK focus_existing_thocky_cb(HWND hwnd, LPARAM lp) {
    (void)lp;
    wchar_t title[256];
    if (GetWindowTextW(hwnd, title, 256) > 0 && wcsstr(title, L"Thocky") != NULL && IsWindowVisible(hwnd)) {
        if (IsIconic(hwnd)) ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
        return FALSE;
    }
    return TRUE;
}

int32_t thocky_gui_acquire_lock(void) {
    HANDLE m = CreateMutexW(NULL, TRUE, kGuiMutexName);
    if (!m) return 1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(m);
        EnumWindows(focus_existing_thocky_cb, 0);
        return 0;
    }
    g_gui_mutex = m;
    return 1;
}

void thocky_gui_release_lock(void) {
    if (g_gui_mutex) {
        ReleaseMutex(g_gui_mutex);
        CloseHandle(g_gui_mutex);
        g_gui_mutex = NULL;
    }
}

int64_t thocky_active_window_app(uint8_t *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return 0;
    HWND hwnd = GetForegroundWindow();
    if (!hwnd) return 0;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) return 0;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return 0;
    wchar_t path[1024];
    DWORD sz = 1024;
    int64_t res = 0;
    if (QueryFullProcessImageNameW(hp, 0, path, &sz) && sz > 0) {
        const wchar_t *base = wcsrchr(path, L'\\');
        if (!base) base = wcsrchr(path, L'/');
        base = base ? (base + 1) : path;
        char utf8[256];
        int n = wide_to_utf8(base, utf8, (int)sizeof(utf8));
        if (n > 0) {
            size_t copy = (size_t)n < out_cap ? (size_t)n : out_cap;
            memcpy(out_buf, utf8, copy);
            res = (int64_t)copy;
        }
    }
    CloseHandle(hp);
    return res;
}

int64_t thocky_lzma_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    return thocky_lzma_decompress_impl(src, src_len, dst, dst_cap);
}

// ── Native WinHTTP HTTPS Client + SHA-256 + Atomic Self-Update ──────────

static bool winhttp_fetch_internal(
    const wchar_t *url,
    uint8_t *mem_buf,
    size_t mem_cap,
    size_t *mem_len,
    const wchar_t *dest_file
) {
    if (!url || wcsncmp(url, L"https://", 8) != 0) return false;

    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256];
    wchar_t path[1536];
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1536;

    if (!WinHttpCrackUrl(url, 0, 0, &uc)) {
        g_mf_last_err = (int32_t)GetLastError();
        return false;
    }

    HINTERNET hSession = WinHttpOpen(
        L"Thocky-Updater/0.4",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    );
    if (!hSession) {
        g_mf_last_err = (int32_t)GetLastError();
        return false;
    }

    WinHttpSetTimeouts(hSession, 10000, 10000, 15000, dest_file ? 120000 : 15000);
    DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (!hConnect) {
        g_mf_last_err = (int32_t)GetLastError();
        WinHttpCloseHandle(hSession);
        return false;
    }

    HINTERNET hReq = WinHttpOpenRequest(
        hConnect,
        L"GET",
        path[0] ? path : L"/",
        NULL,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE
    );
    if (!hReq) {
        g_mf_last_err = (int32_t)GetLastError();
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    WinHttpAddRequestHeaders(
        hReq,
        L"Accept: application/vnd.github+json\r\n",
        (DWORD)-1,
        WINHTTP_ADDREQ_FLAG_ADD
    );

    bool ok = false;
    if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)
        && WinHttpReceiveResponse(hReq, NULL)) {
        DWORD status = 0;
        DWORD status_sz = sizeof(status);
        if (WinHttpQueryHeaders(
                hReq,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX,
                &status,
                &status_sz,
                WINHTTP_NO_HEADER_INDEX
            ) && status >= 200 && status < 300) {

            HANDLE out_f = INVALID_HANDLE_VALUE;
            if (dest_file) {
                out_f = CreateFileW(dest_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            }
            if (!dest_file || out_f != INVALID_HANDLE_VALUE) {
                ok = true;
                size_t total = 0;
                uint8_t chunk[16384];
                for (;;) {
                    DWORD avail = 0;
                    if (!WinHttpQueryDataAvailable(hReq, &avail)) {
                        ok = false;
                        break;
                    }
                    if (avail == 0) break;
                    while (avail > 0) {
                        DWORD to_read = (avail > sizeof(chunk)) ? (DWORD)sizeof(chunk) : avail;
                        DWORD got = 0;
                        if (!WinHttpReadData(hReq, chunk, to_read, &got)) {
                            ok = false;
                            break;
                        }
                        if (got == 0) break;
                        if (dest_file) {
                            DWORD written = 0;
                            if (!WriteFile(out_f, chunk, got, &written, NULL) || written != got) {
                                ok = false;
                                break;
                            }
                        } else if (mem_buf) {
                            size_t copy = (total + got <= mem_cap) ? (size_t)got : (mem_cap > total ? mem_cap - total : 0);
                            if (copy > 0) {
                                memcpy(mem_buf + total, chunk, copy);
                                total += copy;
                            }
                        }
                        avail -= got;
                    }
                    if (!ok) break;
                }
                if (out_f != INVALID_HANDLE_VALUE) {
                    CloseHandle(out_f);
                    if (!ok) DeleteFileW(dest_file);
                }
                if (ok && mem_len) *mem_len = total;
            }
        }
    }

    if (!ok) {
        g_mf_last_err = (int32_t)GetLastError();
    }
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}

int64_t thocky_http_get(const uint8_t *url, size_t url_len, uint8_t *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return -1;
    wchar_t wurl[2048];
    if (utf8_to_wide(url, url_len, wurl, 2048) <= 0) return -1;
    size_t got = 0;
    if (!winhttp_fetch_internal(wurl, out_buf, out_cap, &got, NULL)) return -1;
    return (int64_t)got;
}

int32_t thocky_http_download_file(const uint8_t *url, size_t url_len, const uint8_t *dest, size_t dest_len) {
    wchar_t wurl[2048];
    wchar_t wdest[1024];
    if (utf8_to_wide(url, url_len, wurl, 2048) <= 0) return -1;
    if (utf8_to_wide(dest, dest_len, wdest, 1024) <= 0) return -1;
    return winhttp_fetch_internal(wurl, NULL, 0, NULL, wdest) ? 0 : -1;
}

int32_t thocky_file_sha256(const uint8_t *path, size_t path_len, uint8_t *out_hex, size_t out_cap) {
    if (!out_hex || out_cap < 64) return -1;
    wchar_t wpath[1024];
    if (utf8_to_wide(path, path_len, wpath, 1024) <= 0) return -1;
    HANDLE h = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        g_mf_last_err = (int32_t)GetLastError();
        return -1;
    }
    ThockySha256Ctx ctx;
    thocky_sha256_init(&ctx);
    uint8_t buf[16384];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, buf, sizeof(buf), &got, NULL)) {
            g_mf_last_err = (int32_t)GetLastError();
            CloseHandle(h);
            return -1;
        }
        if (got == 0) break;
        thocky_sha256_update(&ctx, buf, (size_t)got);
    }
    CloseHandle(h);
    char hex[65];
    thocky_sha256_final_hex(&ctx, hex);
    memcpy(out_hex, hex, 64);
    return 64;
}

int32_t thocky_apply_self_update(const uint8_t *staged_path, size_t staged_len, int32_t relaunch_gui) {
    wchar_t wstaged[1024];
    if (utf8_to_wide(staged_path, staged_len, wstaged, 1024) <= 0) return -1;

    thocky_daemon_stop();

    wchar_t cur[1024];
    DWORD n = GetModuleFileNameW(NULL, cur, 1020);
    if (n == 0 || n >= 1010) {
        g_mf_last_err = (int32_t)GetLastError();
        return -1;
    }
    cur[n] = L'\0';

    wchar_t old_path[1040];
    swprintf(old_path, 1040, L"%ls.old", cur);
    DeleteFileW(old_path);

    if (!MoveFileExW(cur, old_path, MOVEFILE_REPLACE_EXISTING)) {
        g_mf_last_err = (int32_t)GetLastError();
        return -1;
    }
    if (!MoveFileExW(wstaged, cur, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
        g_mf_last_err = (int32_t)GetLastError();
        MoveFileExW(old_path, cur, MOVEFILE_REPLACE_EXISTING);
        return -1;
    }

    if (relaunch_gui != 0) {
        wchar_t cmd[1200];
        swprintf(cmd, 1200, L"\"%ls\"", cur);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        if (CreateProcessW(cur, cmd, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    return 0;
}

// ── Background Async WinHTTP Workers (CreateThread) ─────────────────────

typedef struct ThockyWinAsyncGet {
    HANDLE   thread;
    wchar_t  url[2048];
    size_t   max_bytes;
    uint8_t *buf;
    size_t   got;
    LONG     state; // 0=running, 1=ok, -1=failed
} ThockyWinAsyncGet;

static DWORD WINAPI win_async_get_proc(LPVOID arg) {
    ThockyWinAsyncGet *t = (ThockyWinAsyncGet *)arg;
    uint8_t *buf = (uint8_t *)malloc(t->max_bytes > 0 ? t->max_bytes : 1);
    size_t got = 0;
    bool ok = false;
    if (buf) {
        ok = winhttp_fetch_internal(t->url, buf, t->max_bytes, &got, NULL);
    }
    if (ok) {
        t->buf = buf;
        t->got = got;
        InterlockedExchange(&t->state, 1);
    } else {
        free(buf);
        InterlockedExchange(&t->state, -1);
    }
    return 0;
}

int64_t thocky_http_get_async_start(const uint8_t *url, size_t url_len, size_t max_bytes) {
    if (!url || url_len == 0 || max_bytes == 0 || max_bytes > (4u * 1024u * 1024u)) return 0;
    ThockyWinAsyncGet *t = (ThockyWinAsyncGet *)calloc(1, sizeof(ThockyWinAsyncGet));
    if (!t) return 0;
    if (utf8_to_wide(url, url_len, t->url, 2048) <= 0 || wcsncmp(t->url, L"https://", 8) != 0) {
        free(t);
        return 0;
    }
    t->max_bytes = max_bytes;
    t->thread = CreateThread(NULL, 0, win_async_get_proc, t, 0, NULL);
    if (!t->thread) {
        free(t);
        return 0;
    }
    return (int64_t)(uintptr_t)t;
}

int64_t thocky_http_get_async_poll(int64_t task, uint8_t *out_buf, size_t out_cap) {
    if (task <= 0) return -1;
    ThockyWinAsyncGet *t = (ThockyWinAsyncGet *)(uintptr_t)task;
    LONG st = InterlockedCompareExchange(&t->state, 0, 0);
    if (st == 0) return -2;
    WaitForSingleObject(t->thread, INFINITE);
    CloseHandle(t->thread);
    int64_t res = -1;
    if (st == 1 && out_buf && out_cap > 0 && t->buf) {
        size_t copy = t->got < out_cap ? t->got : out_cap;
        memcpy(out_buf, t->buf, copy);
        res = (int64_t)copy;
    }
    free(t->buf);
    free(t);
    return res;
}

void thocky_http_get_async_cancel(int64_t task) {
    if (task <= 0) return;
    ThockyWinAsyncGet *t = (ThockyWinAsyncGet *)(uintptr_t)task;
    WaitForSingleObject(t->thread, INFINITE);
    CloseHandle(t->thread);
    free(t->buf);
    free(t);
}

typedef struct ThockyWinAsyncDl {
    HANDLE  thread;
    wchar_t url[2048];
    wchar_t dest[1024];
    LONG    state; // 0=running, 1=ok, -1=failed
} ThockyWinAsyncDl;

static DWORD WINAPI win_async_dl_proc(LPVOID arg) {
    ThockyWinAsyncDl *t = (ThockyWinAsyncDl *)arg;
    bool ok = winhttp_fetch_internal(t->url, NULL, 0, NULL, t->dest);
    InterlockedExchange(&t->state, ok ? 1 : -1);
    return 0;
}

int64_t thocky_http_dl_async_start(const uint8_t *url, size_t url_len, const uint8_t *dest, size_t dest_len) {
    if (!url || !dest) return 0;
    ThockyWinAsyncDl *t = (ThockyWinAsyncDl *)calloc(1, sizeof(ThockyWinAsyncDl));
    if (!t) return 0;
    if (utf8_to_wide(url, url_len, t->url, 2048) <= 0
        || utf8_to_wide(dest, dest_len, t->dest, 1024) <= 0
        || wcsncmp(t->url, L"https://", 8) != 0) {
        free(t);
        return 0;
    }
    t->thread = CreateThread(NULL, 0, win_async_dl_proc, t, 0, NULL);
    if (!t->thread) {
        free(t);
        return 0;
    }
    return (int64_t)(uintptr_t)t;
}

int32_t thocky_http_dl_async_poll(int64_t task) {
    if (task <= 0) return -1;
    ThockyWinAsyncDl *t = (ThockyWinAsyncDl *)(uintptr_t)task;
    LONG st = InterlockedCompareExchange(&t->state, 0, 0);
    if (st == 0) return -2;
    WaitForSingleObject(t->thread, INFINITE);
    CloseHandle(t->thread);
    free(t);
    return (st == 1) ? 0 : -1;
}

// ── Windows Offline Key-Press Highlight Monitor (Win32 Raw Input) ───────

static bool raw_device_matches_macropad(const wchar_t *dev_name, uint16_t vid) {
    if (is_known_vendor(vid)) return true;
    return wcs_contains_ascii_ci(dev_name, "macropad")
        || wcs_contains_ascii_ci(dev_name, "adafruit")
        || wcs_contains_ascii_ci(dev_name, "seeed")
        || wcs_contains_ascii_ci(dev_name, "xiao")
        || wcs_contains_ascii_ci(dev_name, "rp2040")
        || wcs_contains_ascii_ci(dev_name, "vid_239a")
        || wcs_contains_ascii_ci(dev_name, "vid_2886")
        || wcs_contains_ascii_ci(dev_name, "vid_2e8a")
        || wcs_contains_ascii_ci(dev_name, "vid_feed")
        || wcs_contains_ascii_ci(dev_name, "vid_3434")
        || wcs_contains_ascii_ci(dev_name, "vid_cb10");
}

int64_t thocky_evdev_enumerate(uint8_t *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return 0;

    UINT num = 0;
    if (GetRawInputDeviceList(NULL, &num, sizeof(RAWINPUTDEVICELIST)) != 0 || num == 0) {
        return 0;
    }
    if (num > 256) num = 256;

    RAWINPUTDEVICELIST *list = (RAWINPUTDEVICELIST *)malloc(num * sizeof(RAWINPUTDEVICELIST));
    if (!list) return 0;
    if (GetRawInputDeviceList(list, &num, sizeof(RAWINPUTDEVICELIST)) == (UINT)-1) {
        free(list);
        return 0;
    }

    size_t pos = 0;
    for (UINT i = 0; i < num; i++) {
        if (list[i].dwType != RIM_TYPEKEYBOARD && list[i].dwType != RIM_TYPEMOUSE) {
            continue;
        }
        wchar_t dname[1024];
        UINT dlen = 1024;
        if (GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICENAME, dname, &dlen) == (UINT)-1) {
            continue;
        }
        dname[1023] = L'\0';

        uint16_t vid = 0;
        RID_DEVICE_INFO info;
        memset(&info, 0, sizeof(info));
        info.cbSize = sizeof(RID_DEVICE_INFO);
        UINT isz = sizeof(RID_DEVICE_INFO);
        if (GetRawInputDeviceInfoW(list[i].hDevice, RIDI_DEVICEINFO, &info, &isz) != (UINT)-1) {
            if (info.dwType == RIM_TYPEHID) {
                vid = (uint16_t)(info.hid.dwVendorId & 0xFFFFu);
            }
        }

        if (!raw_device_matches_macropad(dname, vid)) continue;

        char path_utf8[1024];
        if (wide_to_utf8(dname, path_utf8, (int)sizeof(path_utf8)) <= 0) continue;
        sanitize_field(path_utf8);

        const char *kind = (list[i].dwType == RIM_TYPEKEYBOARD) ? "RawInput Keyboard" : "RawInput Mouse";
        char rec[2200];
        int n = snprintf(rec, sizeof(rec), "%s\t%s\t1\t%s\n", path_utf8, path_utf8, kind);
        if (n > 0 && pos + (size_t)n <= out_cap) {
            memcpy(out_buf + pos, rec, (size_t)n);
            pos += (size_t)n;
        }
    }

    free(list);
    return (int64_t)pos;
}

// Convert Windows Raw Input keyboard (MakeCode, Flags, VKey) to Linux evdev KEY_* code.
static uint16_t win_raw_key_to_evdev(USHORT make_code, USHORT flags, USHORT vkey) {
    bool e0 = (flags & RI_KEY_E0) != 0;
    // Standard PS/2 Set-1 scan codes (1..88) match Linux evdev KEY_* directly when not E0!
    if (!e0 && make_code >= 1u && make_code <= 88u && make_code != 70u) {
        return (uint16_t)make_code;
    }
    if (e0) {
        switch (make_code) {
            case 0x1Cu: return 96u;  // KP_ENTER
            case 0x1Du: return 97u;  // RCTRL
            case 0x35u: return 98u;  // KP_/
            case 0x37u: return 99u;  // SYSRQ / PRINTSCREEN
            case 0x38u: return 100u; // RALT
            case 0x47u: return 102u; // HOME
            case 0x48u: return 103u; // UP
            case 0x49u: return 104u; // PGUP
            case 0x4Bu: return 105u; // LEFT
            case 0x4Du: return 106u; // RIGHT
            case 0x4Fu: return 107u; // END
            case 0x50u: return 108u; // DOWN
            case 0x51u: return 109u; // PGDN
            case 0x52u: return 110u; // INSERT
            case 0x53u: return 111u; // DELETE
            case 0x5Bu: return 125u; // LGUI
            case 0x5Cu: return 126u; // RGUI
            default: break;
        }
    }
    // Fallback by VKey (handles media keys, F13..F16, etc.)
    switch (vkey) {
        case VK_VOLUME_MUTE:       return 113u;
        case VK_VOLUME_DOWN:       return 114u;
        case VK_VOLUME_UP:         return 115u;
        case VK_MEDIA_NEXT_TRACK:  return 163u;
        case VK_MEDIA_PLAY_PAUSE:  return 164u;
        case VK_MEDIA_PREV_TRACK:  return 165u;
        case VK_MEDIA_STOP:        return 166u;
        case VK_F13:               return 183u;
        case VK_F14:               return 184u;
        case VK_F15:               return 185u;
        case VK_F16:               return 186u;
        case VK_LWIN:              return 125u;
        case VK_RWIN:              return 126u;
        default:                   return 0u;
    }
}

#define THOCKY_RAW_RING_CAP 64u
#define THOCKY_RAW_MAX_SUBS 32u

typedef struct ThockyWinRawMon {
    CRITICAL_SECTION cs;
    wchar_t          target_path[1024];
    HANDLE           matched_hdev;
    uint8_t          ring[THOCKY_RAW_RING_CAP][24];
    uint32_t         head;
    uint32_t         tail;
} ThockyWinRawMon;

// Win32 RegisterRawInputDevices is process-wide per (UsagePage, Usage).
// Use a single reference-counted dispatcher window/thread that fans out WM_INPUT
// to all active ThockyWinRawMon subscribers so keyboard, NKRO, and mouse/wheel interfaces
// all receive events simultaneously without overwriting one another.
static INIT_ONCE        g_raw_hub_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_raw_hub_cs;
static ThockyWinRawMon     *g_raw_subs[THOCKY_RAW_MAX_SUBS];
static size_t           g_raw_sub_count = 0;
static HANDLE           g_raw_hub_thread = NULL;
static HANDLE           g_raw_hub_ready = NULL;
static HWND             g_raw_hub_hwnd = NULL;

static BOOL CALLBACK raw_hub_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    InitializeCriticalSection(&g_raw_hub_cs);
    return TRUE;
}

static void ensure_raw_hub_cs(void) {
    InitOnceExecuteOnce(&g_raw_hub_once, raw_hub_init_cb, NULL, NULL);
}

static void raw_mon_push(ThockyWinRawMon *mon, uint16_t ev_type, uint16_t code, int32_t value) {
    uint8_t frame[24];
    memset(frame, 0, sizeof(frame));
    frame[16] = (uint8_t)(ev_type & 0xFFu);
    frame[17] = (uint8_t)((ev_type >> 8) & 0xFFu);
    frame[18] = (uint8_t)(code & 0xFFu);
    frame[19] = (uint8_t)((code >> 8) & 0xFFu);
    uint32_t uv = (uint32_t)value;
    frame[20] = (uint8_t)(uv & 0xFFu);
    frame[21] = (uint8_t)((uv >> 8) & 0xFFu);
    frame[22] = (uint8_t)((uv >> 16) & 0xFFu);
    frame[23] = (uint8_t)((uv >> 24) & 0xFFu);

    EnterCriticalSection(&mon->cs);
    uint32_t next = (mon->tail + 1u) % THOCKY_RAW_RING_CAP;
    if (next != mon->head) {
        memcpy(mon->ring[mon->tail], frame, 24);
        mon->tail = next;
    }
    LeaveCriticalSection(&mon->cs);
}

static bool raw_mon_matches_device(ThockyWinRawMon *mon, HANDLE hdev, const wchar_t *dname) {
    if (!hdev) return false;
    if (mon->matched_hdev && mon->matched_hdev == hdev) return true;
    if (dname && dname[0] != L'\0' && wcs_equals_ci(dname, mon->target_path)) {
        mon->matched_hdev = hdev;
        return true;
    }
    return false;
}

static LRESULT CALLBACK raw_mon_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_INPUT) {
        UINT sz = 0;
        GetRawInputData((HRAWINPUT)lp, RID_INPUT, NULL, &sz, sizeof(RAWINPUTHEADER));
        if (sz > 0 && sz <= 512) {
            uint8_t buf[512];
            if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, buf, &sz, sizeof(RAWINPUTHEADER)) == sz) {
                RAWINPUT *raw = (RAWINPUT *)buf;
                HANDLE hdev = raw->header.hDevice;
                wchar_t dname[1024];
                dname[0] = L'\0';
                bool fetched_name = false;

                EnterCriticalSection(&g_raw_hub_cs);
                for (size_t i = 0; i < g_raw_sub_count; i++) {
                    ThockyWinRawMon *mon = g_raw_subs[i];
                    if (!mon) continue;
                    if (!mon->matched_hdev || mon->matched_hdev != hdev) {
                        if (!fetched_name && hdev) {
                            UINT dlen = 1024;
                            if (GetRawInputDeviceInfoW(hdev, RIDI_DEVICENAME, dname, &dlen) != (UINT)-1) {
                                dname[1023] = L'\0';
                            } else {
                                dname[0] = L'\0';
                            }
                            fetched_name = true;
                        }
                    }
                    if (!raw_mon_matches_device(mon, hdev, dname)) continue;

                    if (raw->header.dwType == RIM_TYPEKEYBOARD) {
                        uint16_t ev = win_raw_key_to_evdev(
                            raw->data.keyboard.MakeCode,
                            raw->data.keyboard.Flags,
                            raw->data.keyboard.VKey
                        );
                        if (ev != 0u) {
                            int32_t pressed = (raw->data.keyboard.Flags & RI_KEY_BREAK) ? 0 : 1;
                            raw_mon_push(mon, 1u, ev, pressed);
                        }
                    } else if (raw->header.dwType == RIM_TYPEMOUSE) {
                        if (raw->data.mouse.usButtonFlags & RI_MOUSE_WHEEL) {
                            SHORT delta = (SHORT)raw->data.mouse.usButtonData;
                            if (delta != 0) {
                                raw_mon_push(mon, 2u, 8u, delta > 0 ? 1 : -1);
                            }
                        }
                    }
                }
                LeaveCriticalSection(&g_raw_hub_cs);
            }
        }
        return 0;
    }
    if (msg == WM_CLOSE) {
        DestroyWindow(hwnd);
        return 0;
    }
    if (msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static DWORD WINAPI raw_mon_thread(LPVOID param) {
    (void)param;
    HINSTANCE hinst = GetModuleHandleW(NULL);

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = raw_mon_wndproc;
    wc.hInstance = hinst;
    wc.lpszClassName = L"ThockyRawInputClass";
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        0, wc.lpszClassName, L"", 0, 0, 0, 0, 0,
        HWND_MESSAGE, NULL, hinst, NULL
    );
    g_raw_hub_hwnd = hwnd;

    if (hwnd) {
        RAWINPUTDEVICE rids[2];
        memset(rids, 0, sizeof(rids));
        rids[0].usUsagePage = 0x01u; // Generic Desktop
        rids[0].usUsage = 0x06u;     // Keyboard
        rids[0].dwFlags = RIDEV_INPUTSINK;
        rids[0].hwndTarget = hwnd;

        rids[1].usUsagePage = 0x01u; // Generic Desktop
        rids[1].usUsage = 0x02u;     // Mouse (wheel)
        rids[1].dwFlags = RIDEV_INPUTSINK;
        rids[1].hwndTarget = hwnd;

        RegisterRawInputDevices(rids, 2, sizeof(RAWINPUTDEVICE));
    }

    SetEvent(g_raw_hub_ready);
    if (!hwnd) return 0;

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

static bool raw_hub_start_if_needed(void) {
    if (g_raw_hub_thread && g_raw_hub_hwnd) return true;

    g_raw_hub_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_raw_hub_ready) return false;
    g_raw_hub_hwnd = NULL;
    g_raw_hub_thread = CreateThread(NULL, 0, raw_mon_thread, NULL, 0, NULL);
    if (!g_raw_hub_thread) {
        CloseHandle(g_raw_hub_ready);
        g_raw_hub_ready = NULL;
        return false;
    }
    WaitForSingleObject(g_raw_hub_ready, 1000);
    if (!g_raw_hub_hwnd) {
        WaitForSingleObject(g_raw_hub_thread, 500);
        CloseHandle(g_raw_hub_thread);
        g_raw_hub_thread = NULL;
        CloseHandle(g_raw_hub_ready);
        g_raw_hub_ready = NULL;
        return false;
    }
    return true;
}

static void raw_hub_stop_locked_and_join(void) {
    HWND hwnd = g_raw_hub_hwnd;
    HANDLE th = g_raw_hub_thread;
    HANDLE ev = g_raw_hub_ready;
    g_raw_hub_hwnd = NULL;
    g_raw_hub_thread = NULL;
    g_raw_hub_ready = NULL;
    LeaveCriticalSection(&g_raw_hub_cs);

    if (hwnd) {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    if (th) {
        WaitForSingleObject(th, 1500);
        CloseHandle(th);
    }
    if (ev) {
        CloseHandle(ev);
    }
}

int64_t thocky_evdev_open(const uint8_t *path, size_t path_len) {
    ensure_raw_hub_cs();

    ThockyWinRawMon *mon = (ThockyWinRawMon *)calloc(1, sizeof(ThockyWinRawMon));
    if (!mon) return 0;
    if (utf8_to_wide(path, path_len, mon->target_path, 1024) <= 0) {
        free(mon);
        return 0;
    }
    InitializeCriticalSection(&mon->cs);

    EnterCriticalSection(&g_raw_hub_cs);
    if (g_raw_sub_count >= THOCKY_RAW_MAX_SUBS) {
        LeaveCriticalSection(&g_raw_hub_cs);
        DeleteCriticalSection(&mon->cs);
        free(mon);
        return 0;
    }
    bool need_start = (g_raw_sub_count == 0);
    g_raw_subs[g_raw_sub_count++] = mon;
    LeaveCriticalSection(&g_raw_hub_cs);

    if (need_start && !raw_hub_start_if_needed()) {
        EnterCriticalSection(&g_raw_hub_cs);
        for (size_t i = 0; i < g_raw_sub_count; i++) {
            if (g_raw_subs[i] == mon) {
                g_raw_subs[i] = g_raw_subs[--g_raw_sub_count];
                break;
            }
        }
        LeaveCriticalSection(&g_raw_hub_cs);
        DeleteCriticalSection(&mon->cs);
        free(mon);
        return 0;
    }
    return (int64_t)(uintptr_t)mon;
}

void thocky_evdev_close(int64_t handle) {
    if (handle <= 0) return;
    ensure_raw_hub_cs();
    ThockyWinRawMon *mon = (ThockyWinRawMon *)(uintptr_t)handle;

    EnterCriticalSection(&g_raw_hub_cs);
    for (size_t i = 0; i < g_raw_sub_count; i++) {
        if (g_raw_subs[i] == mon) {
            g_raw_subs[i] = g_raw_subs[--g_raw_sub_count];
            break;
        }
    }
    bool should_stop = (g_raw_sub_count == 0);
    if (should_stop) {
        raw_hub_stop_locked_and_join();
    } else {
        LeaveCriticalSection(&g_raw_hub_cs);
    }

    DeleteCriticalSection(&mon->cs);
    free(mon);
}

int32_t thocky_evdev_poll_read(int64_t handle, uint8_t *out_frames, size_t out_cap) {
    if (handle <= 0 || !out_frames || out_cap < 24) return 0;
    ThockyWinRawMon *mon = (ThockyWinRawMon *)(uintptr_t)handle;

    size_t total = 0;
    EnterCriticalSection(&mon->cs);
    while (mon->head != mon->tail && total + 24 <= out_cap) {
        memcpy(out_frames + total, mon->ring[mon->head], 24);
        mon->head = (mon->head + 1u) % THOCKY_RAW_RING_CAP;
        total += 24;
    }
    LeaveCriticalSection(&mon->cs);
    return (int32_t)total;
}
