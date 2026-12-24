# ElNino 14.42

<p align="center">
  <img src="project-logo.png" alt="ElNino" width="180">
</p>

A clean, single-firmware PS5 jailbreak chain targeting **firmware 14.42** on **PS5 Pro**,
built on the [ElNino](https://github.com/BreadJS/elnino) WebKit exploit structure by
BreadJS, Ascend & GK1899.

The page runs automatically when opened — no URL parameters or query switches.
Once milestones are verified and stable, the static site can be deployed (for example
on GitHub Pages) so anyone on 14.42 can open a URL directly without a local server.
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
| Kernel read/write primitive | Verified on hardware |
| Root credentials and sandbox escape | Verified on hardware |
| Debug Settings unlock | Verified on hardware |
| `jitshm` executable memory | Verified on hardware |
| Native ELF loader | Planned |
| FPKG / game backups | **Not supported** (out of scope) |

## How to run

You only need **Node.js** on a computer on the same Wi-Fi/LAN as the PS5.

### Option 1 — User's Guide DNS (original ElNino method)

`tools/host.js` runs DNS and HTTPS on the local machine. It maps
`manuals.playstation.net` to your computer and serves this repository directly, so
opening **User's Guide** on the PS5 opens the chain directly — no URL typing needed.

1. Generate a self-signed certificate and combine key + certificate into one PEM file
   (for example in a directory outside the repo, or at `certs/localhost.pem` — do not
   commit certificates):
   ```bash
   openssl req -x509 -newkey rsa:2048 -keyout /tmp/elnino-key.pem -out /tmp/elnino-cert.pem \
     -days 365 -nodes -subj "/CN=manuals.playstation.net"
   cat /tmp/elnino-key.pem /tmp/elnino-cert.pem > /tmp/elnino-combined.pem
   ```
2. Start the host server (replace `<LAN IP>` with your computer's LAN address and
   `<router DNS>` with your router's address, usually `192.168.1.1`):
   ```bash
   sudo node tools/host.js --ip <LAN IP> --root . --cert /tmp/elnino-combined.pem --upstream <router DNS>
   ```
3. On PS5: **Settings → Network → Settings → Set Up Internet Connection** → your
   connection → **Advanced Settings** → **DNS Settings: Manual** → Primary DNS =
   `<LAN IP>`, Secondary DNS left empty. Save.
4. Open **Settings → User's Guide** — it loads `index.html` directly from
   `tools/host.js`. All `/beacon/*` progress logs are printed and written to `--log`
   if specified.

### Option 2 — Plain HTTP (`tools/serve.js`)

1. Run `node tools/serve.js` from the repository root (default port `8080`).
2. Open `http://<LAN IP>:8080/` in the PS5 browser. The chain starts on page load.

## Reliability and expected misses

Heap-groom and pipe-reclaim stages are probabilistic — **some runs will miss**. That is
normal for this class of exploit, not necessarily a regression:

- **Pure userland entry miss (`no-observer-client`):** happens before any kernel
  memory is touched. The page automatically retries up to 2 times by reloading the
  clean URL (no URL parameters added).
- **Kernel reclaim / leak misses (`KRW_FAIL_*`):** after pipe sprays and kernel
  reclaims, reloading the browser mid-state is unsafe and can crash the console.
  Do **not** just reload. Fully **restart the PS5** (power cycle or Restart — not Rest
  Mode) and open the URL again on a fresh boot. A native PS5 notification also reports
  the kernel-stage verdict so you do not have to watch the browser banner.
- **System dialog "There is not enough free system memory":** a PS5 memory-pressure
  limit on the browser process. Do not rely on continuing the run after it; leave the
  dialog alone, power off/restart the console fully, and retry on a fresh boot.
- Most sessions succeed within a few clean restarts. If you are testing a build and
  get repeated identical failures after a clean restart, report the exact verdict
  string shown on screen.

## Hosting and deployment

- The runtime is a **plain static site**: `index.html` and relative files under `src/`
  work from any static HTTP/HTTPS host, including a GitHub Pages project subpath such
  as `/elnino-14.42/`. Runtime code has **no localhost requirement**.
- As in upstream ElNino, `index.html` enables `/beacon/*` progress reporting
  (`PROBE_SEND = true`). Reporting is fire-and-forget and never blocks the chain.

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
src/native/krw.js             14.42 kernel R/W module (GPU stale-PTE + pipe reclaim)
src/native/priv.js            Root, Debug Settings, sandbox and jitshm stage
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
