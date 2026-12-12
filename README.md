# iOSDeOb

A self-hosted iOS/Android reverse-engineering workbench. Upload an `.ipa`,
`.apk`, or `.aab` and get a Hopper/JADX-style browser for it — a switcher at the top of
the page ("🍎 iOSDeOb" / "🤖 AndroidDeOb") flips between the two, each with its
own scan list:

- **iOS (`.ipa`)**: unzipped bundle contents, an Objective-C class/method
  tree, ARM64 disassembly with a Ghidra-backed pseudo-C decompiler, scan
  comparison, and Frida-based dynamic instrumentation against a real device.
- **Android (`.apk`, `.aab`)**: original archive contents, a parsed AndroidManifest.xml,
  a DEX class/method/field tree, JADX-decompiled Java + smali disassembly
  per class, and scan comparison. See [Android support](#android-support)
  for what's not there yet (dynamic analysis, MCP tools).

Both platforms also expose their analysis to AI agents — see
[Setting up the MCP server](#4-optional-set-up-the-mcp-server).

Built for de-obfuscating and understanding IPAs/APKs you own or are
explicitly authorized to test — see [Responsible use](#responsible-use).

## Features

- **File browser** — the unpacked `Payload/*.app` tree, Info.plist and
  entitlements parsed and rendered, previews for text/plist/image files, raw
  download for anything else.
- **Objective-C class browser** — every class, its superclass, methods
  (instance + class), properties, ivars and protocols, parsed straight from
  Mach-O load commands and ObjC runtime metadata (no `class-dump` dependency).
  Deep-links from a method straight into its disassembly.
- **ARM64 disassembly + decompiler** — on-demand `radare2` disassembly and
  Ghidra pseudo-C decompilation per function, with caller/callee cross-refs
  resolved against the class and symbol tables. Results are cached so
  re-opening a function is instant.
- **Search** — function/symbol and file-path search across the whole scan,
  plus a global cross-scan search from the header.
- **Scan comparison** — pick two scans and see exactly what differs: files
  added/removed/resized, classes added/removed/changed, functions
  added/removed.
- **Dynamic analysis (Frida)** — install/run the app on a jailbroken device
  you control (pick it from a device dropdown — USB is auto-detected, or add
  one wirelessly by its `host:port`) and trace it live: Objective-C method
  calls on classes you pick, outgoing network requests
  (URL/method/headers/body), and keychain/CommonCrypto/TLS-trust-evaluation
  checkpoints — plus **your own custom Frida script**, uploaded through the
  UI and run alongside the built-in hooks in its own isolated script
  instance. This piece runs natively on your Mac, not in Docker, and is
  entirely optional/additive — see [Setting up dynamic analysis](#3-optional-set-up-dynamic-analysis-frida-bridge).
- **reFlutter** — for Flutter apps (where the ObjC/DEX class browsers come up
  nearly empty, because Dart compiles to an opaque native snapshot), patch the
  app's Flutter engine with [reFlutter](https://github.com/Impact-I/reFlutter):
  either reroute its traffic through a Burp proxy, or make it emit a `dump.dart`
  of the reconstructed Dart library/class/function layout at launch. Upload an
  `.ipa`/`.apk`, pick the mode (APKs can be debug-signed in place so they
  install directly), download the patched build, then
  upload the device-produced `dump.dart` to browse the recovered Dart symbol
  tree. Works for both iOS and Android — see [reFlutter](#reflutter-patching-flutter-apps).
- **MCP server** — exposes the same analysis as MCP tools, so Claude Code,
  Claude Desktop, or any other MCP client can upload an IPA/APK and reason
  about what it does: file browsing and decompiled code on iOS (Ghidra
  pseudo-C), plus AndroidManifest/DEX browsing and JADX + smali
  decompilation on Android — see
  [Setting up the MCP server](#4-optional-set-up-the-mcp-server).

## WebDeOb

To share a WebDeOb-only Docker setup, run
`python3 scripts/package_webdeob.py /path/to/WebDeOb.zip`. The archive contains
a standalone Compose app, source, setup instructions, and the Chrome recorder.
The repository's main Compose setup continues to include all three tools.

Select **WebDeOb** in the top switcher and enter an HTTP or HTTPS URL for a
site you own or are authorized to review. For internal sites, set
`WEBDEOB_INTERNAL_NETWORKS=10.24.0.0/16,192.168.30.0/24` with your approved
app subnets in the Compose `.env` and recreate the API container. DNS names
in those subnets work without per-host entries. `WEBDEOB_INTERNAL_HOSTS`
remains available for exact-host exceptions. Docker must resolve and reach
the private DNS names. The capture saves the starting HTML,
linked same-origin pages, and JavaScript and CSS referenced by those
pages, including module preloads and literal imports. The Chrome recorder can
add browser-loaded static assets to a fresh capture. **Capture Browser Sources**
starts with Chrome only. It saves the initial page's served files and source-map
originals when their contents are available, and offers a **Download source ZIP**
button. **Start recording** opens an interactive Chrome tab. Return to
WebDeOb and click **Stop recording** to save later sources and API requests.
A session covers same-origin navigation for up to 10 minutes. **API Endpoints** lists references found in saved HTML and JavaScript
with the destination server, method when identifiable, and a link to the
source line. **Environment & Secrets** flags common Angular environment
settings and potential hardcoded credentials in the saved HTML and scripts.
The crawler also saves directly linked same-origin environment JSON with
detected credential values masked. These
references come from static inspection. Captures skip
authentication, browser execution, and cross-origin resources. Each run is
limited to 30 requests and 10 MiB initially. JavaScript files can be up to
5 MiB each. A recorder pass can add up to 30 requests and 10 MiB.

For automatic **Runtime Requests**, load the included `webdeob-recorder`
Chrome extension once. In Chrome, open Extensions → Manage Extensions,
enable **Developer mode**, choose **Load unpacked**, and select that folder.
Refresh WebDeOb at `http://localhost:8080` or `http://127.0.0.1:8080`.
Submitting a URL then records API requests from a temporary browser tab and
saves the page, script and line when Chrome provides them. The recorder
observes the initial load plus six seconds, up to eighteen seconds total.
It does not click through the site. Chrome may display a debugging banner
while the recording runs.

To attach a recording of a longer or interactive session, open
DevTools → Network, enable **Preserve log** if you will navigate, reload the
page, and use the app. Export a sanitized HAR and import it under **Runtime
Requests**. WebDeOb stores the request method, URL path, status and available
page and initiator metadata. Parsing runs in the dashboard browser. Click a runtime request to inspect request and
response headers, status, and recorded sizes. Headers retain their names and
only allowlisted media types or numeric lengths as values. JSON previews
show structure. Text, numeric values, and sensitive fields are masked in the
browser and checked again on the server. Query values and raw bodies are
omitted. The server receives sanitized metadata and previews. Each import
replaces the previously saved recording for that capture.


### WebDeOb MCP reports

Restart the existing MCP server to load `list_webdeob_captures` and
`get_webdeob_report`. The saved capture IDs are the same ones used in the
dashboard. Fetch the overview first, then paginate through the static,
runtime, and environment sections as needed. The report includes evidence
locations and destination servers. It omits credential values, raw source,
headers, and bodies.

For example, ask your agent to list the saved WebDeOb captures and summarize
a selected capture by destination server, possible credential exposure, and
supporting file or script locations. Ask it to distinguish static references
from requests observed at runtime. The standalone ZIP includes an optional
Docker MCP service and setup instructions.

## Flutter function names

The native worker uses [dae](https://github.com/ejfkdev/dae) locally to recover
library, class and method names from supported ARM64 and x86-64 Dart AOT
snapshots. Open **Functions** on iOS or **Flutter Functions** on Android and
select **Named Flutter functions**. Search and JSON export include aliases when
multiple methods share code. iOS runs recovery at scan time. Android runs it
when a library is first indexed. Existing iOS scans can be reanalyzed.
Stripped entries keep address labels, and obfuscated identifiers may remain
short or unreadable. ARM32 uses available native symbols. Importing a matching
`dump.dart` is optional and takes precedence over automatically recovered names.

## Android support

Switch to "🤖 AndroidDeOb" at the top of the page and drop an `.apk` or `.aab`.
For app bundles, the workbench reads the base module manifest and indexes DEX files across modules. Static
analysis parity with the iOS side: file browser, a parsed
AndroidManifest.xml (package, permissions, components, SDK levels), a
DEX class browser (methods/fields/access flags for every app-defined
class), and scan comparison across two Android uploads.

For Flutter release builds containing `libapp.so`, open **Flutter Functions**.
Choose a library by module and ABI. The native worker reads the Dart AOT
instruction tables on first use and caches results per library. Search by
name or hex address, select a function for assembly, pseudo-C and direct
references, or choose **Export Flutter JSON**. **Import dump.dart** matches
exact library offsets from the same build and ABI. Entries without names use
address labels. Debug builds without AOT code and unsupported snapshot layouts
cannot provide this index.

Selecting a class triggers on-demand decompilation — the same "click it,
watch it decompile, then it's cached" model as iOS's function disassembly —
via [JADX](https://github.com/skylot/jadx) for Java and
[apktool](https://apktool.org/) for smali, shown side by side. JADX genuinely
only processes the one class you clicked; apktool has no equivalent
single-class mode, so the smali side costs a full (but fast) dex
disassembly on whichever class you open first.

**Not yet built** — a natural follow-up, not a fundamental limitation:
- **Dynamic analysis (Frida)** — Frida itself supports Android, but Java
  method tracing needs its own hook design, separate from `frida-bridge`'s
  ObjC-specific one.

Android static analysis is available to AI agents too: `mcp-server` exposes
`upload_apk`, `list_android_scans`, `get_android_manifest`,
`list_android_classes`, `get_android_class`, `decompile_android_class`,
`list_android_flutter_functions`, `get_android_flutter_function`, and
file-browsing tools alongside the iOS set.

## reFlutter (patching Flutter apps)

Flutter compiles Dart to an opaque native snapshot, so the ObjC and DEX class
browsers show almost nothing for a Flutter app. The **reFlutter** section
(🦋 in the nav rail, on both the iOS and Android sides) patches the app's
Flutter engine so you can actually see inside it.

1. Pick a mode:
   - **Display absolute code offsets (dump.dart)** — the patched build writes a
     `dump.dart` to its sandbox at launch: the reconstructed Dart
     library → class → function layout with code offsets. This is the one for
     reverse engineering.
   - **Traffic monitoring & interception** — reroutes the app's traffic to a
     Burp proxy at an IP you provide (port 8083), which also sidesteps TLS
     pinning for inspection.
2. Drop an `.ipa` (iOS) or `.apk` (Android). The `reflutter` service downloads
   the matching pre-patched Flutter engine, swaps it in, and repackages.
   - **Android only:** leave **"Debug-sign the patched APK"** checked and the
     service signs + zipaligns the result with `uber-apk-signer`'s debug key,
     so the download installs directly (`adb install …`) with no extra step.
3. Download the patched build. If you turned off debug-signing (or it's iOS),
   it's **unsigned** — re-sign it yourself first (Android:
   `java -jar uber-apk-signer.jar -a <file>.RE.apk`; iOS: Sideloadly/`codesign`).
4. Run the signed build on a device you control, pull the `dump.dart` it wrote,
   and upload it into the **dump.dart viewer** to browse the recovered Dart
   library/class/function tree (with a filter and the code offsets). Cross-
   reference those offsets against the binary in the Workbench.

Like the rest of the app, this is for apps you own or are explicitly authorized
to test — see [Responsible use](#responsible-use).

## Architecture

```
proxy           (Caddy)             — TLS/reverse-proxy, the only port you talk to (8080)
web             (React + TypeScript)— the SPA (iOS + Android, switched in the UI)
api             (FastAPI)           — uploads, SQLite persistence, job orchestration
worker          (Celery)            — the ONLY thing that touches untrusted IPAs;
                                       fully network-isolated, never executes them —
                                       extraction, ObjC/Mach-O parsing, r2/Ghidra calls
worker-android  (Celery)            — the Android analog of `worker`, same isolation
                                       posture — extraction, androguard manifest/DEX
                                       parsing, JADX decompile, apktool smali
reflutter       (Celery)            — patches Flutter apps with reFlutter; the ONE
                                       service with internet egress, because reFlutter
                                       downloads the matching pre-patched engine from
                                       GitHub. Patches/repackages only — never executes.
redis                                — Celery broker (shared by all workers, separate queues)
```

`worker`/`worker-android` run on an internal, egress-free Docker network with
a read-only root filesystem — they parse untrusted binaries but never
execute them. `reflutter` is the deliberate exception: it needs outbound HTTPS
to fetch the pre-patched Flutter engine, so it sits on its own egress-capable
network (`egress-net`) while still reaching `redis`/`api` over the internal
one. It only patches and repackages the uploaded app — it never runs it — and
its output is unsigned, so you re-sign and install it yourself.

Two more pieces run **outside** Docker, directly on your Mac, and are both
entirely optional:

- **`frida-bridge`** (dynamic analysis) — needs real USB access to a
  jailbroken device, which Docker Desktop can't pass through to a container.
  It's a second Celery worker consuming a separate queue the containerized
  `worker` never listens on.
- **`mcp-server`** — a plain Python process your MCP client launches
  directly; it just makes the same HTTP calls to the API that your browser
  does.

If you never set either of these up, the rest of the app works exactly the
same.

## Project layout

```
api/            FastAPI backend — routes, models, schemas (both iOS and Android)
worker/         Celery worker that does the iOS static analysis (Docker)
worker-android/ Celery worker that does the Android static analysis (Docker)
reflutter/      Celery worker that patches Flutter apps with reFlutter (Docker, has egress)
web/            React + TypeScript frontend (iOS + Android, switched in the UI)
proxy/          Caddy config (the reverse proxy in front of everything)
frida-bridge/   Dynamic-analysis worker — runs on your host, not in Docker (iOS only)
mcp-server/     MCP server — also runs on your host (iOS and Android)
docker-compose.yml   Defines proxy/web/api/worker/worker-android/reflutter/redis
```

## Prerequisites

- **[Docker Desktop](https://www.docker.com/products/docker-desktop/)** (or
  Docker Engine + Compose on Linux) — required for everything except dynamic
  analysis and the MCP server. The images build and run on both x86-64
  (amd64) and ARM64 hosts.
- **macOS** — `frida-bridge` (dynamic analysis) specifically needs macOS for
  USB device access; the rest of the stack is platform-agnostic.
- **Git**.
- For dynamic analysis only: **Python 3.10+**, **Node.js + npm**, and a
  **jailbroken iOS device** with `frida-server` installed on it.
- For the MCP server only: **Python 3.10+** and an MCP-compatible client
  (Claude Code, Claude Desktop, Cursor, etc.).

Throughout this guide, `/path/to/iOSDeOb` means wherever you clone this repo
— run `pwd` from the project root any time you need the real value.

## 1. Get the app running

```bash
git clone <this-repo-url> iOSDeOb
cd iOSDeOb
```

(Optional) set a non-default internal auth token — this is the shared
secret the API and its background workers use to talk to each other
internally; the stack works fine with the default, but don't reuse the
default if this will be reachable by anyone other than you:

```bash
echo "INTERNAL_TOKEN=$(openssl rand -hex 32)" > .env
```

Build and start everything:

```bash
docker compose up -d --build
```

First build pulls a handful of base images, compiles `radare2`/`r2ghidra` in
the `worker` image, and downloads a JDK + JADX + apktool into the
`worker-android` image — expect several minutes the first time, and
**1.5–3GB images** for both, which is normal for bundled RE tooling.

## 2. Verify it's up

```bash
curl http://localhost:8080/api/health
# {"status":"ok"}
```

Open **http://localhost:8080** in a browser, upload a test `.ipa` (a
dev-signed or ad-hoc build — see [Known limitations](#known-limitations) for
why a straight-from-App-Store one won't work), and confirm it reaches
`ready` status, then browse its Files/Classes/Functions tabs. Switch to
"🤖 AndroidDeOb" at the top and try the same with a test `.apk` — any APK
works there, no signing caveat.

If port `8080` (or `8000`/`6379`, which `api`/`redis` also publish to
`127.0.0.1`) is already used by something else on your machine, Docker will
fail to start that service — see
[Troubleshooting](#troubleshooting).

## 3. (Optional) Set up dynamic analysis (frida-bridge)

Skip this section entirely if you don't need to trace a live app on a
device — everything above already works without it.

Once you've done the one-time setup below, `./run-host-services.sh` (in the
project root) starts frida-bridge and/or the MCP server for you — it
handles the venv/npm/agent-build steps itself on first run, so you don't
need to repeat the manual commands below every time. Run it with no
argument for an interactive menu, or `./run-host-services.sh 2` to jump
straight to frida-bridge only.

```bash
cd frida-bridge
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Check your device's `frida-server` version first** — the `frida` pin in
`requirements.txt` must match it exactly, or every real call fails with
`unable to communicate with remote frida-server; please ensure that major
versions match`. Check via your jailbreak tweak manager (Sileo/Zebra —
search "frida") or `frida-server --version` over on-device SSH, then update
the version pin in `requirements.txt` if it differs before running
`pip install`.

Confirm the device is visible (run directly in a terminal, not through a
script — it needs a real TTY):

```bash
frida-ls-devices
```

Build the injected agent (needs Node/npm):

```bash
npm install
npm run build
```

Start the worker — leave this running in its own terminal tab:

```bash
export REDIS_URL=redis://localhost:6379/0
export API_INTERNAL_URL=http://localhost:8000
export INTERNAL_TOKEN=dev-internal-token-change-me   # match your .env if you set one
celery -A bridge.celery_app worker -Q frida --pool=solo --loglevel=INFO
```

Then open the **"🧬 Dynamic analysis"** page from the app's header. Full
details — picking/adding devices (including wireless via an SSH tunnel),
what gets captured, custom scripts, and troubleshooting — are in
[frida-bridge/README.md](frida-bridge/README.md).

## 4. (Optional) Set up the MCP server

Skip this if you don't use an MCP-compatible AI client. `./run-host-services.sh 1`
(or the interactive menu) handles the one-time venv setup below and starts it
for you — note your MCP client normally spawns its own instance per its own
config rather than attaching to a standalone one, so running it this way is
mainly useful as a quick "does it start cleanly" check.

```bash
cd mcp-server
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

With the Docker stack running, open the **"🔌 MCP setup"** button in the web
UI — it generates the exact config block for your client (Claude Desktop,
Claude Code, or a generic one) with the right absolute paths for your clone
of this repo already filled in, plus a tool reference and troubleshooting
tips. Or see [mcp-server/server.py](mcp-server/server.py) directly.

## Data model / storage

SQLite (WAL mode) on a named volume, owned entirely by `api`. Parsed results
(file tree, plists, classes, symbols, disasm/decompile output, dynamic-trace
events) are persisted there; the worker re-extracts from the original
uploaded `.ipa` (also on a named volume) on demand rather than keeping raw
extracted trees around indefinitely.

## Known limitations

- **FairPlay-encrypted App Store IPAs don't work.** Decrypting one requires
  running the binary, which conflicts with "never execute untrusted
  uploads." Use a dev-signed, ad-hoc, or already-decrypted build.
- **Swift metadata recovery is partial** — good for Objective-C, best-effort
  for Swift's own type metadata.
- **Decompiler output won't match Hopper/IDA/Ghidra-desktop quality**,
  especially around `objc_msgSend` call-site resolution — it's r2ghidra
  wired into a web UI, not a from-scratch decompiler.
- **Dynamic-trace network bodies show as "binary (compressed)"** when an app
  gzips its request bodies (common — Firebase, Crashlytics, Branch, GA all
  do this by default); the agent deliberately doesn't attempt in-process
  gzip decompression via hand-built native `zlib` bindings, since getting a
  native struct layout wrong risks corrupting the traced process.
- **JADX output on heavily obfuscated/Kotlin-heavy APKs can be lossy**, same
  caveat any JADX-based tool carries — it's the same decompiler MobSF and
  most Android RE workbenches use, not a from-scratch one either.
- **First open of any class costs a full-dex apktool disassembly pass**
  (only for the smali half — JADX's `--single-class` mode is genuinely
  scoped to the one class you clicked). Fast in practice, but every distinct
  class's first open pays it, since nothing is cached across requests on the
  worker side — see [Android support](#android-support).
- Multi-user auth was deliberately deferred — this is a personal/small-team
  tool right now, not a multi-tenant service.

## Troubleshooting

- **A service fails to start / "port is already allocated"** — something
  else on your Mac is already using `8080`, `8000`, or `6379`. Find and stop
  it, or change the host-side port in `docker-compose.yml` (the left side of
  `"127.0.0.1:8000:8000"` — only the left side is safe to change).
- **A container was working, then a `docker compose up -d <service>` seems
  to do nothing** — Compose only recreates a container when it detects a
  config change; if you edited `docker-compose.yml` and it's not taking
  effect, force it: `docker compose up -d --force-recreate <service>`.
- **`frida-bridge` can't reach Redis/the API** — both need to be reachable
  from your host at `localhost:6379` / `localhost:8000`; confirm with
  `docker compose ps` that `redis` and `api` show a `127.0.0.1:...->...`
  port mapping, not just an internal one.
- **Dynamic analysis / MCP server specific issues** — see the
  troubleshooting sections in
  [frida-bridge/README.md](frida-bridge/README.md) and the in-app MCP setup
  page respectively.

## Responsible use

This is static- and dynamic-analysis tooling in the spirit of MobSF, JADX,
and Ghidra: point it at IPAs/APKs you own, that you built, or that you have
explicit authorization to test. The dynamic-analysis feature instruments a
real, running app on a real device — only do that against apps/devices
you're authorized to test, and only while you intend a trace to happen.
