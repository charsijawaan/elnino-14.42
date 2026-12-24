# ElNino 14.42

<p align="center">
  <img src="project-logo.png" alt="ElNino" width="180">
</p>

A clean, single-firmware PS5 jailbreak chain targeting **firmware 14.42** on **PS5 Pro**,
built on the [ElNino](https://github.com/BreadJS/elnino) WebKit exploit structure by
BreadJS, Ascend & GK1899.

The page runs automatically when opened — no URL parameters or query switches.
All progress is shown live in the on-screen **Logs** panel using the original ElNino UI.
On any firmware other than `14.42` the page stops cleanly before loading exploit code.

## Supported target

| Item | Value |
| :--- | :--- |
| Firmware | **14.42** (exact version string `14.42`) |
| Console | **PS5 Pro (retail)** — tested on hardware |
| Base PS5 / PS5 Slim on 14.42 | Untested — not guaranteed |

You can confirm your exact version in **Settings → System → Console Information**.

> **Stay on 14.42.** Disable automatic system software updates
> (**Settings → System → System Software Update and Settings →** turn off
> *Download Update Files Automatically* and *Install Update Files Automatically*) and
> do not accept firmware update prompts.

## What works

| Stage | Status on retail PS5 Pro 14.42 |
| :--- | :--- |
| WebKit `fontRanges` userland arbitrary read/write | Verified on hardware |
| Kernel read/write primitive | Planned — added next |
| Root credentials and sandbox escape | Planned |
| Debug Settings unlock | Planned |
| `jitshm` executable memory and native ELF loader | Planned |
| FPKG / game backups | **Not supported** (out of scope) |

## How to run (local LAN hosting)

You only need **Node.js** on a computer on the same Wi-Fi/LAN as the PS5.

1. Clone or download this repository onto the computer.
2. From the repository root, start the local server:

   ```bash
   node tools/serve.js
   ```

   By default it listens on port `8080` (`PORT=8081 node tools/serve.js` to change it).
3. The server prints a URL such as `http://192.168.1.36:8080/`. Open that exact URL in the
   PS5 browser. No query parameters are required; the chain starts on page load.

### Local hosting notes

- `tools/serve.js` serves files with `no-store` headers and logs HTTP and `/beacon/*`
  requests to its terminal. Everything stays on your local LAN — no external telemetry
  endpoints are contacted.
- For the **User's Guide DNS route** (`manuals.playstation.net`), upstream's HTTPS/DNS
  helper `tools/host.js` is also included. It expects a combined PEM (private key +
  certificate) at `certs/localhost.pem` (or via `--cert`) and privileges for ports
  `53`/`443`. Plain HTTP via `tools/serve.js` is the simplest method for direct browser
  URL testing.

## Repository layout

```text
index.html                    Original ElNino UI and local script entry
styles.css                    Original ElNino stylesheet
src/main.js                   Firmware gate (14.42 only) and script loader
src/core.js                   Logger, screen steps and shared helpers
src/firmware/                 14.42 offsets, calibration and supported list
src/webkit/arw.js             fontRanges userland R/W primitives
src/webkit/fontranges-entry.js Userland entry and ARW handoff (PS5 Pro memory tuning)
src/native/boot.fast.js       Native stage bootstrap and stage milestones
src/native/rop.js, call.js,
src/native/arena.js           ElNino ROP / native call / arena helpers
src/userland.js               ElNino file helpers
tools/serve.js                Zero-dependency local HTTP server
tools/host.js                 Upstream DNS + HTTPS host helper
```

## Credits

Upstream **ElNino** chain by **BreadJS**, **Ascend** & **GK1899**:
https://github.com/BreadJS/elnino

- **BreadJS**, **Ascend** & **GK1899** — authors
- **SSN (Jaden Miller)** — gave us userland R/W
- **TFujiwara** — gave NaN subscription for GLM 5.3
- **discodrew** — for using Claude subscription
- **UnknownLabs community** — thanks for the ride and the fun calls

### PR Credits (upstream ElNino)

- **n13ldo** — small fixes for 14.00 support

## License

Licensed under the **GNU General Public License v3.0** (see `LICENSE`, inherited from
upstream ElNino).
