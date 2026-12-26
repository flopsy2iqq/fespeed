<p align="center"><img src="docs/assets/banner.en.png" alt="fespeed: cable and mobile internet at the same time" width="100%"></p>

<p align="center">
  <a href="https://github.com/flopsy2iqq/fespeed/actions/workflows/ci.yml"><img src="https://github.com/flopsy2iqq/fespeed/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/flopsy2iqq/fespeed/releases"><img src="https://img.shields.io/github/v/release/flopsy2iqq/fespeed?include_prereleases&label=release&color=2f6fe4" alt="Release"></a>
  <img src="https://img.shields.io/badge/Windows-10%20x64-2f6fe4" alt="Windows 10 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-e0901c" alt="MIT license"></a>
  <a href="https://ko-fi.com/flopsy2iq"><img src="https://img.shields.io/badge/Ko--fi-support-ff5e5b?logo=kofi&logoColor=white" alt="Support on Ko-fi"></a>
  <a href="https://www.patreon.com/c/flopsy2iq"><img src="https://img.shields.io/badge/Patreon-support-ff424d?logo=patreon&logoColor=white" alt="Support on Patreon"></a>
</p>

<p align="center"><a href="README.md">Русский</a> · <b>English</b></p>

fespeed keeps your cable connection and your phone's mobile internet on at the same time and spreads
connections over both. A Steam download uses the two together, a game or a call stays on the one with
the steadier ping, and losing one source does not take you offline. There is no server, account or
subscription. The interface is in Russian.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/window-dark.png">
  <img src="docs/assets/window-light.png" alt="The fespeed window: total speed, sources, list of connections">
</picture>

<p align="center"><sub>Screenshots show demo data.</sub></p>

## What you get

- **More speed when there are many connections.** Steam, Windows Update, torrents and a browser with
  a dozen tabs add up the speed of both sources.
- **Steady games and calls.** Discord, Telegram and games get the most stable source and do not jump
  between sources. You can pin one for them.
- **Failover.** Every source is checked once a second, and new connections go to one that works.
- **Sources change on the fly.** Cable, a USB-tethered phone, a Wi-Fi dongle: up to four at once, no
  restart.
- **One file.** The window, the service and the driver are inside `fespeed.exe`.

### What it cannot do

- **Speed up a single connection.** A file downloaded over one connection uses one source. Adding up
  speeds inside one connection takes a server in the middle, and there is none here.
- **IPv6.** While fespeed is on, IPv6 is blocked on its sources and programs fall back to IPv4.
- **Unsolicited inbound UDP**, such as forwarded torrent ports or hosting a game.

## Install

1. Download `fespeed.exe` from [Releases](https://github.com/flopsy2iqq/fespeed/releases).
2. Run it. The file is not code-signed, so SmartScreen may warn you: "More info", then "Run anyway".
   Its SHA-256 checksum is next to it in the release.
3. Press «Установить» (Install). Windows asks for administrator rights once, to install the service.
4. Tick your sources. fespeed starts by itself; the power button turns it off and on again.

Connect the phone with USB tethering, or share its Wi-Fi to a dongle. You need Windows 10 x64 and
[WebView2](https://developer.microsoft.com/microsoft-edge/webview2/), which most PCs already have.
Windows 11 has not been tested.

To update, quit the tray icon, run the new `fespeed.exe` and agree to update the service. To remove
it, run `fespeed.exe uninstall` in an administrator console.

## Two modes

| | Stable («Стабильно») | Max («Максимум») |
|---|---|---|
| A site | stays on one source | every connection picks again |
| Steam, Epic and Windows Update downloads | all sources | all sources |
| Multi-connection download from an ordinary site | one source | all sources |
| Logins tied to your IP address | keep working | may drop |

A short built-in list of Russian banks, government services and captchas stays on one source in both
modes.

## How it works

```mermaid
flowchart TB
  A[Programs] --> T[Wintun adapter and gVisor network stack]
  T --> B{What kind of connection?}
  B -->|download, site, video| F[The faster source]
  B -->|game, call| S[The steadier source]
  F --> C[Cable]
  F --> M[Phone]
  S --> C
  S -.-> M
```

A service routes IPv4 traffic into a virtual adapter, works out the program, site and kind of load
behind each connection, and opens it through a socket bound to the chosen network card. If the
service dies, the adapter and its routes go with it and Windows carries on as usual.

The [design document](docs/design.md) (in Russian) has everything down to thresholds and timers.

## What it connects to on its own

There is no telemetry, account or update check. The service itself makes these connections:

- **DNS.** While fespeed is on, names are resolved by Yandex DNS (`77.88.8.8`) and Cloudflare
  (`1.1.1.1` over HTTPS), whichever answers first. Local names go to your router.
- **Link checks.** Short connections once a second to Yandex, Cloudflare, Google and Quad9 addresses
  through each source.
- **Speed measurement.** Up to 4 MB from `mirror.truenetwork.ru` or `deb.debian.org` when a source
  connects, and at most every half an hour while it is idle.

Settings and the log are in `%ProgramData%\fespeed`. Site names are not written to the log.

## Troubleshooting

### The Wintun driver is broken («Драйвер Wintun повреждён»)

Windows answers the adapter setup with error `0x1C`: the driver is registered but its files are gone.
After three such failures in a row fespeed stops trying. Your normal internet keeps working.

The driver package is shared by every program that uses Wintun, so fespeed never removes it itself.

1. Close programs that may use Wintun: Cloudflare WARP, Proton VPN, WireGuard and other VPNs.
2. List the drivers in an administrator console:
   ```powershell
   pnputil /enum-drivers
   ```
3. Find the entry with the original name `wintun.inf` from WireGuard LLC and note its published name,
   such as `oem14.inf`.
4. Delete the package, using that name:
   ```powershell
   pnputil /delete-driver oem14.inf /uninstall /force
   ```
5. Press «Повторить» (Retry) in fespeed, and it installs the driver again. Other VPNs put theirs back
   the next time they start.

### The internet works but fespeed is paused

The reason is under the power button. Usually another VPN has taken all traffic, or the Windows
mobile hotspot is on. fespeed resumes by itself once the reason is gone.

### A game refuses to start with fespeed on

Some anti-cheat systems dislike virtual adapters. Turn fespeed off with the power button while you
play.

## Build

You need Go 1.26.3 or newer. No C compiler and no npm.

```powershell
git clone https://github.com/flopsy2iqq/fespeed
cd fespeed
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1 -Test
```

The result is `bin\fespeed.exe`. The interface tests need Node.js and are skipped without it.

You can open the window in a browser with demo data, without the service or administrator rights:

```powershell
python -m http.server 8765 --bind 127.0.0.1 --directory internal/gui/frontend
```

## Support

fespeed is free, with no ads and no paid features. If it is useful to you, you can support the author
on [Ko-fi](https://ko-fi.com/flopsy2iq) or [Patreon](https://www.patreon.com/c/flopsy2iq).

## License

The fespeed code is under the [MIT](LICENSE) license. Library licenses are collected in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). The embedded `wintun.dll` belongs to WireGuard LLC
and is distributed unchanged under [its own license](internal/install/wintun/LICENSE.txt). fespeed is
not affiliated with WireGuard LLC.
