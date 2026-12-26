<div align="center">
  <img src="assets/icons/thocky-icon.png" alt="Thocky App Icon" width="112" />
  <h1>Thocky</h1>
  <p><strong>VIA without the browser. Vial without the 2009 UI.</strong></p>
  <p>A fast, genuinely ergonomic, native desktop configurator and zero-dependency background gesture runner for QMK, VIA, and Vial keyboards &amp; macropads — for Windows and Linux.</p>

  <p>
    <a href="https://codeplue.github.io/thocky/"><img src="https://img.shields.io/badge/Landing_Page-codeplue.github.io%2Fthocky-ff6b4a?style=for-the-badge" alt="Landing Page" /></a>
    <a href="https://github.com/CodePlue/thocky/releases/latest"><img src="https://img.shields.io/github/v/release/CodePlue/thocky?style=for-the-badge&color=38d9a9" alt="Latest Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="MIT License" /></a>
  </p>

  <img src="assets/hero-banner.jpg" alt="Thocky Studio Hero" width="100%" />
</div>

---

## Why Thocky?

VIA abandoned its native desktop app for a Chrome-only WebHID web app, and Vial's desktop UI still feels stuck in 2009. **Thocky** is built from the ground up as the native, offline, ergonomic alternative:

- **Zero browser, zero WebHID, zero Electron, zero external DLLs** — D3D12 + DirectWrite on Windows, Vulkan/wgpu on Linux.
- **One-click auto-updates** — automatically checks GitHub Releases and lights up a `⬇ vX.Y.Z` download icon right in the top bar. One click downloads, verifies SHA-256, atomically swaps the binary, and relaunches.
- **Tap, Double-Tap & Hold on any VIA or Vial board** — native Vial tap-dance onboard, plus a lightweight built-in background gesture runner (`--daemon`) using Win32 `SendInput` (Windows) or `/dev/uinput` (Linux) with zero third-party drivers.
- **Ergonomic-first workflow:**
  - Live **Hold Rhythm Bar** + **"Match my press"** tap-speed calibration
  - **Plain-English Key Story** (*"Tap sends Copy · Double tap sends Cut · Hold sends Sel All (200 ms)"*)
  - **Layer-trap guardrails** with 1-click *"Add 'Back to Layer 0'"*
  - **1-Click Starter Packs** (*Dev & Git*, *Browser & Reading*, *Media & Calls*, *Single-Switch Essentials*)
  - **Multi-step Undo / Redo** (`Ctrl+Z` / `Ctrl+Shift+Z`) + inline toast Undo
  - **Named Macro Slots (`M0–M15`)** with live EEPROM byte budget
  - **Printable SVG Keycap Legend Card** (`⎙ Legend`) & `.json` profile export/import

---

## Quick Install

### Windows (PowerShell — zero UAC)
```powershell
irm https://raw.githubusercontent.com/CodePlue/thocky/main/packaging/install.ps1 | iex
```
Or download `Thocky-Setup-x64.exe` / `thocky-windows-x64.exe` from [GitHub Releases](https://github.com/CodePlue/thocky/releases/latest).

### Linux
```sh
curl -fsSL https://raw.githubusercontent.com/CodePlue/thocky/main/packaging/install.sh | sh
```
Or download the `.deb` package / standalone binary from [GitHub Releases](https://github.com/CodePlue/thocky/releases/latest).

Both installers register Thocky in system search (Windows **Start Menu** + **Installed Apps**; Linux **Freedesktop `.desktop`**, **hicolor icons**, and **AppStream metadata**). You can also run `thocky --install` / `thocky --uninstall` directly from any downloaded binary.

---

## Standard OS Storage Locations

Thocky follows native OS conventions everywhere — zero clutter in your home folder:

| Data | Windows | Linux (XDG) |
| --- | --- | --- |
| **Executable** | `%LOCALAPPDATA%\Programs\Thocky\thocky.exe` | `~/.local/bin/thocky` (or `/usr/bin/thocky`) |
| **Config & Keymaps** | `%APPDATA%\Thocky\state.json` | `$XDG_CONFIG_HOME/thocky/state.json` (`~/.config/thocky/`) |
| **Logs** | `%LOCALAPPDATA%\Thocky\thocky.log` | `$XDG_STATE_HOME/thocky/thocky.log` (`~/.local/state/thocky/`) |
| **Update Cache** | `%LOCALAPPDATA%\Thocky\Cache\updates\` | `$XDG_CACHE_HOME/thocky/updates/` (`~/.cache/thocky/`) |
| **Runtime PID** | `%LOCALAPPDATA%\Thocky\thocky-gui.pid` | `$XDG_RUNTIME_DIR/thocky-gui.pid` |
| **App Launcher** | Start Menu `Thocky.lnk` + `HKCU\...\Uninstall\Thocky` | `$XDG_DATA_HOME/applications/io.github.codeplue.Thocky.desktop` |
| **Login Autostart** | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | `$XDG_CONFIG_HOME/autostart/thocky-daemon.desktop` |

### Environment Overrides
- `THOCKY_STATE_PATH`, `THOCKY_LOG_PATH` — override state or log paths
- `THOCKY_NO_UPDATE_CHECK=1` — disable automatic startup update check
- `THOCKY_HID_TIMEOUT_MS`, `THOCKY_MATRIX_POLL_MS`, `THOCKY_GESTURE_POLL_MS` — tune polling timings

---

## Linux USB HID Permissions (Zero Terminal Needed)

On Linux, click **Allow Access & Connect** inside Thocky (or run `sudo thocky --install-udev`). Thocky installs `/etc/udev/rules.d/70-thocky.rules` using secure `MODE="0660", GROUP="users", TAG+="uaccess"` permissions covering:
- All **Vial** boards automatically (`ATTRS{serial}=="*vial:f64c2b3c*"`)
- 20+ popular QMK/VIA vendors + any currently connected VIA Raw HID board (`UsagePage 0xFF60`)
- `/dev/uinput` for built-in host gestures (no `ydotoold` required)

On **Windows**, USB Raw HID and `SendInput` work out of the box with zero drivers and zero admin prompts.

---

## CLI Flags

```text
thocky                 Launch the native desktop studio
thocky --daemon        Run the headless background gesture daemon
thocky --install       Install into standard user app directory & system search
thocky --uninstall     Remove desktop integration, shortcuts & autostart (keeps profiles)
thocky --install-udev  Install secure Linux udev rules (run via sudo or pkexec)
thocky --check-update  Check GitHub Releases for a newer version
thocky --update        Download, verify SHA-256, and update in place
thocky --version       Print installed version
```

---

## Building from Source

Requires the [Blood](https://github.com/anomalyco/blood) toolchain (`0.0.23+`) and Clang (plus Windows SDK on Windows).

```sh
# Typecheck & ownership-check the workspace
blood check

# Run all 33 native core tests (protocol, gestures, config, SHA-256, updater)
blood test core

# Run app tests (Windows native: `blood test app`; Linux VM: `blood test app --engine vm`)
blood test app --engine vm

# Build native desktop app (Windows)
blood build thocky_app.main --release -o thocky.exe

# Build standalone background gesture daemon (Linux or Windows)
blood build thocky_core.main --release -o thocky-daemon
```

### Cross-compiling Windows daemon from Linux (via `xwin`)
```sh
BLOOD_CC="$(pwd)/win-cc" blood build thocky_core.main --target windows-x64 -o thocky-daemon.exe
```

---

## License

MIT — see [LICENSE](LICENSE).
