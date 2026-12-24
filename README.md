# IllGoDeObThem

A self-hosted reverse-engineering and analysis workbench for iOS, Android, and web applications. Upload an `.ipa`, `.apk`, or `.aab` for static mobile analysis, capture web application evidence with WebDeOb, and investigate live iPhone logs and crashes. The dashboard also includes Agentic Analysis and MCP tools for AI-assisted investigation.

The mobile workbenches have separate scan lists:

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

## Agentic Analysis

Open **Agentic Analysis** in the full dashboard's top switcher and select a ready
Android or iOS scan, or a saved WebDeOb capture. Enter a provider API key and a
model ID, then ask about the scan or choose **Generate report**. You can ask
follow-up questions and download any answer as Markdown.

When upgrading an existing source-based Docker Compose stack, rebuild the API
with `docker compose up -d --build --no-deps api`. The frontend reads the local
source files, while the API runs from its built image.

**OpenCode Go** is available by default. Use a key from an eligible workspace
and a Go model ID from the [OpenCode Go model list](https://opencode.ai/docs/console/go/#models).
**Test connection** sends a short sample prompt to check your key and model
without using a saved scan. It can count toward your provider usage.
For another provider, select **Custom OpenAI-compatible provider** and enter its
public HTTPS **Base URL**, such as `https://api.example.com/v1`. The dashboard
saves the URL in your browser. For a local or private provider, turn on
**Connect from this browser (local/private)** and enter a URL reachable from
the browser, such as `http://localhost:11434/v1`. Allow the dashboard origin
in the provider's CORS settings. If the dashboard is served over HTTPS, use a
provider URL that the browser allows from that page. The API key is optional
for direct connections. The provider model must support Chat Completions with
function calling. `AGENT_ANALYSIS_BASE_URL` remains available as a default for
server-side connections.

The chosen provider receives your prompts, recent conversation, and selected
scan metadata. Available evidence includes Android manifest details, iOS bundle
settings and entitlement names, mobile class and file indexes, and saved WebDeOb
endpoint, runtime, and environment summaries. The agent reads bounded pages from
the selected scan. API keys and conversations are held in the dashboard's memory
and clear on reload. Download a report to keep a copy.

## WebDeOb

Select **WebDeOb** in the full stack's top switcher, or use the standalone
Docker Compose package when you only need web captures.

### Publish and share the standalone images

To publish WebDeOb and its optional MCP server, package the source, extract it, and build the two standalone images for Linux amd64 and arm64. Sign in to Docker Hub and use the namespace and tag you want to share.

```sh
docker login
python3 scripts/package_webdeob.py /path/to/WebDeOb.zip
unzip /path/to/WebDeOb.zip -d /path/to/package
cd /path/to/package/WebDeOb
DOCKER_NS=your-dockerhub-namespace
TAG=v1.7.0
docker buildx build --platform linux/amd64,linux/arm64 --push -t "$DOCKER_NS/iosdeob-webdeob:$TAG" .
docker buildx build --platform linux/amd64,linux/arm64 --push -f Dockerfile.mcp -t "$DOCKER_NS/iosdeob-webdeob-mcp:$TAG" .
```

This publishes `iosdeob-webdeob` and `iosdeob-webdeob-mcp` under the chosen
namespace. The ZIP includes the pull-only Compose file, the Chrome recorder,
and instructions for building from source if needed.

### Run the standalone package

Extract `WebDeOb.zip` and open a terminal in the `WebDeOb` folder. Copy
`.env.example` to `.env` and set `DOCKER_NS` and `TAG` to the values used
for publishing. If the repositories are private, sign in to Docker Hub.
Then pull and start the dashboard.

```sh
docker compose -f compose.pull.yaml pull
docker compose -f compose.pull.yaml up -d
```

Open [WebDeOb](http://localhost:8080). Saved captures stay in the Compose
`captures` volume. If you want MCP, pull its optional image and follow the
[standalone MCP setup](webdeob-standalone/README.md#mcp-reports).

```sh
docker compose -f compose.pull.yaml --profile mcp pull mcp
```

### Capture and inspect a web app

Enter an HTTP or HTTPS URL for a site you own or are authorized to review.
For internal apps, set `WEBDEOB_INTERNAL_NETWORKS` to your approved private
subnets in `.env` and recreate the service. `WEBDEOB_INTERNAL_HOSTS` accepts
exact-host exceptions. Docker must resolve and reach those DNS names.

- **Capture source** saves the starting HTML, linked same-origin pages, and
  referenced JavaScript and CSS, including module preloads and literal
  imports. It can also save directly linked environment JSON.
- **Capture Browser Sources** saves static files from Chrome's initial page
  load, including later-loaded bundles, styles, images, and fonts. Use
  **Source files → Download source ZIP** to export them.
- **Start recording** opens the site in Chrome. Click through the app, then
  return to the dashboard and choose **Stop recording**. A session covers
  same-origin navigation for up to 10 minutes.

For browser capture, open `chrome://extensions`, enable **Developer mode**,
and use **Load unpacked** to select the included `webdeob-recorder` folder.
Reload that extension after an update. Use the dashboard at
`http://localhost:8080` or `http://127.0.0.1:8080` for recording.

**API Endpoints** lists static references with their destination and source
line. **Environment & Secrets** flags possible hardcoded credentials and
masks their values in the findings list. **Runtime Requests** shows observed
calls, their destination and initiator, and masked request and response
details. You can also import a sanitized HAR.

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
snapshots. Open **Flutter Functions** on either platform and select **Named
Flutter functions**. On iOS, the tab shows the `App.framework` index and opens
individual functions in the disassembly viewer. Search and JSON export include aliases when
multiple methods share code. iOS runs recovery at scan time. Android runs it
when a library is first indexed. For an older iOS scan with a Flutter framework
and no function index, choose **Re-analyze scan** from the Flutter Functions tab.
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

Throughout this guide, `/path/to/IllGoDeObThem` means wherever you clone this repo
— run `pwd` from the project root any time you need the real value.

## 1. Get the app running

```bash
git clone https://github.com/Algorithmssssssss/illGoDeObThem.git IllGoDeObThem
cd IllGoDeObThem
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

### iOS Logs (USB app console)

Install the host USB utilities with `brew install libimobiledevice` and restart
`./run-host-services.sh 2` (or `3` to run MCP as well). Open **iOS Logs** in the
web app on the same Mac, connect and trust your iPhone, select it, and start
capture before opening the app. No app injection is needed.

The console captures device system logs and defaults to **Auto** app filtering.
It uses the existing Frida USB connection to identify the foreground app, with
foreground events in the device logs as a fallback. Returning to the Home Screen
or exiting an app keeps the last detected app selected. Choose a previously
detected app or **All device processes** to inspect earlier logs. The search box
and errors/crashes toggle apply additional filters. No app injection is needed.

Capture continues while you navigate between dashboard tabs and stopping or
restarting capture retains the history. Log batches are saved locally in browser
IndexedDB for the selected device and restored after a page reload. Older/Newer
controls browse retained lines. **Clear history** removes the selected device's
saved logs. Export downloads all matching logs, including earlier pages.

To retrieve saved crash reports, select a detected app and click **Fetch crash
reports**, or choose All device processes and enter the executable name. Reports
are copied without removing them from the phone. Automatic detection depends on
what iOS and Frida expose, and iOS may redact or omit log messages. Crash reports
may take time to appear.

For a custom local web origin, set `IPHONE_LOG_ORIGINS` to its exact origin
(space-separated for multiple origins) before starting the host bridge. The
standard local ports 8080 and 5173 are allowed automatically.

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

### Download and browse mobile scan artifacts (v1.8)

Use `platform="ios"` for IPA scans and `platform="android"` for APK or AAB scans.

- `get_artifact_metadata(scan_id, platform)` returns application identity and version,
  filename, archive size, SHA-256 and upload status.
- `get_artifact_hashes(scan_id, platform)` returns the archive integrity metadata.
- `get_archive_manifest(scan_id, platform, cursor=0, limit=200, path?, glob?, include_hashes=false)`
  lists actual ZIP entries and optionally hashes each returned file. Follow `next_cursor`
  with the same filters until it is null.
- `download_artifact(scan_id, platform, dest_path?)` streams the original archive to the MCP
  host and verifies its SHA-256. Omit the destination for a temporary local directory.
- `download_archive_member(scan_id, platform, path, dest_path?, offset?, length?)` exports a
  member or a byte range. Offsets are relative to the uncompressed member.

Existing `list_files` and `list_android_files` support `cursor`, `path`, `glob` and
`recursive=false` for directory browsing. Their tree listings include implicit directories.
Use the archive manifest when counting physical ZIP entries.

The REST endpoints `/api/ipas/{ipa_id}/download` and `/api/apks/{apk_id}/download` serve the
original archives with integrity headers. Both whole-archive and member download endpoints
accept single HTTP byte ranges, with `206 Partial Content` for satisfiable ranges.

### Search mobile archive contents (v1.8)

- `search_artifact(scan_id, platform, query_regex, literal=false, case_sensitive=false, path_glob?, ...)`
  searches archive member contents and groups identical matches across files and ABIs.
- `search_strings(scan_id, platform, category="all", query?, path_glob?, ...)` extracts printable
  strings or presets for URLs, hosts, cloud keys, PEM blocks, JWTs, storage keys and high-entropy candidates.
- `find_high_entropy_blobs(scan_id, platform, path_glob?, min_length=64, min_entropy=3.5, ...)`
  returns candidate lengths, entropy, encodings and source offsets with values masked.
- `read_binary_slice(scan_id, platform, path, offset=0, length=256)` reads exact bytes as hex
  (up to 64 KiB), including a SHA-256 of the slice and file-backed native segment mapping.
- `get_scan_artifact_summary(scan_id, platform)` summarizes entry counts, sizes, extensions,
  Android ABIs, iOS frameworks, debug files and potential protected containers.

Search results include archive-relative member paths, member-relative byte offsets as integers and
hex strings, the encoding, a deduplication key, hit counts and bounded contexts. ELF load segments
and Mach-O slices provide virtual addresses when the matched source bytes are file-backed. The
search API masks recognized secret-like strings and opaque values by default. Explicit binary slice
reads return raw bytes.

Search defaults to UTF-8 bytes and UTF-16LE text with a BOM or ASCII-compatible embedded strings.
Pass `decode=["utf8","utf16le","base64"]` to also search decoded contiguous Base64 candidates.
For decoded matches, offsets point to the originating encoded bytes and include a decoded offset.

Follow `next_cursor` with the same filters and member cursor for more result groups, then use
`next_member_cursor` if the search exhausted its archive-byte budget. Coverage reports skipped
members, incomplete regex searches and oversized Base64 candidates. Searches have a 256 MiB per-member
limit, a 768 MiB per-call byte budget, a 4 MiB Base64 candidate decoding limit, and a bounded time and
occurrence budget. Narrow the member glob when coverage is incomplete.

### Inspect Flutter AOT snapshots (v1.8)

The unified Flutter MCP tools accept `platform="android"` (APK/AAB) or `platform="ios"` (IPA).

- `get_flutter_info(scan_id, platform, member?, architecture?, slice_offset?)` discovers Flutter
  libraries and reports legacy or unified snapshot symbols, snapshot hash, builds and engine versions
  where identifiable, along with shipped debug files and protection hints.
- `list_flutter_functions(scan_id, platform, member?, architecture?, slice_offset?, query?, offset=0, limit=50)`
  indexes the Dart instruction table, recovers names where supported, and retains address-based
  placeholders for unnamed code. Follow `next_offset`.
- `get_flutter_function(scan_id, platform, member?, architecture?, slice_offset?, address?, name?)`
  resolves exactly one function by address or name. Includes native decompilation, Dart pseudocode,
  and matching object-pool strings when the decoder provides them.
- `list_flutter_strings(scan_id, platform, member?, architecture?, slice_offset?, query?, offset=0, limit=50)`
  searches actual decoded Dart object-table strings, groups duplicate values and masks recognized
  credentials. Matching literal byte offsets are reported when present in the selected binary.

Both legacy VM/isolate symbol sets and newer unified Dart snapshot symbols are supported. Android
members are selected by full archive path (for example `lib/arm64-v8a/libapp.so`); iOS members use
`App.framework/App` and exact Mach-O slice selection. Omit the member to select the preferred library.
Names recovered from obfuscated snapshots may still be obfuscated. Shipped symbol-map files are
listed for further analysis, and their original address/name mapping is a separate symbolication task.

### Inspect Android and iOS package security (v1.8)

Android tools use the existing Android analysis worker and the platform APK signature verifier.

- `get_android_manifest_xml(apk_id, module="base")` decodes the manifest and returns full XML,
  application security flags, declared and resolved component attributes, intent filters, SDK
  versions, metadata and network-security/backup resource references.
- `get_android_resources(apk_id, query?, type?, offset=0, limit=50)` searches compiled resource
  names, IDs, values and archive paths. Follow `next_offset` for more entries.
- `read_android_resource_xml(apk_id, path)` decodes the XML at its precise archive path, even
  when its filename is obfuscated.
- `verify_android_signature(apk_id)` checks the original APK with apksigner and returns overall
  verification, individual signature schemes, signer certificate/public-key SHA-256 fingerprints
  and diagnostics. APK scheme verification requires an APK; detached v4 signatures are separate.
- `get_android_scan_info(apk_id, include_security=true)` also fills missing security metadata for
  ready scans.

For iOS:

- `get_provisioning_profile(ipa_id, path?)` verifies and decodes the embedded provisioning
  profile's CMS signature and reads team identity, expiration and provisioning entitlements.
  CMS content verification does not establish certificate-chain trust.
- `get_ios_package_security(ipa_id)` exposes the main app's ATS settings, Firebase configuration
  and decoded Dart defines when present.
- `search_plists(ipa_id, keys?, path_glob?, offset=0, limit=50)` searches XML and binary plists,
  including nested keys. `decode_plist_value(ipa_id, path, key, encoding="auto")` reads an exact
  value or decodes Base64/DartDefines.
- `get_macho_info` and `list_macho_members` expose `cryptid`, `fairplay_encrypted` and whether
  an encryption load command was present for each architecture slice.

Credential-like values are masked in package metadata. Android resource tables include APK
configurations and AAB protobuf item values; complex AAB compound values are identified separately.

### Inspect debug symbols and symbolicate addresses (v1.8)

These read-only tools work against existing IPA and APK scans and their shipped debug artifacts.

- `list_symbol_files(scan_id, platform="ios", query?, include_embedded=true, offset=0, limit=100)`
  inventories shipped symbols, dSYM/DWARF, ELF debug files, symbol maps and embedded debug information.
- `parse_symbols(scan_id, path, platform="ios", query?, architecture?, slice_offset?, offset=0, limit=200)`
  recovers function names, source paths, developer build locations and security-related symbols.
  Search by name, path or hexadecimal address and follow the pagination metadata.
- `summarize_debug_exposure(scan_id, platform="ios", include_embedded=true)` reports debug artifact
  sizes, source-path categories, project-associated security symbols and coverage limits.
- `symbolicate(scan_id, addresses, platform="ios", member?, symbol_path?, architecture?, slice_offset?, build_uuid?, build_id?, address_kind="virtual", runtime_base?)`
  resolves up to 100 addresses per call to original functions and available source lines. Use
  `image_offset` for image-relative PCs or `runtime` with the image load address to account for relocation.

Apple version-7 symbol caches (including shipped Flutter symbols), Mach-O dSYM/DWARF and ELF
debug information support address resolution. External debug artifacts are matched by Mach-O UUID
and architecture or ELF build ID/debuglink CRC. Standalone artifacts without a matching binary
are labeled accordingly. Unsupported symbol cache variants and map files can expose names and
paths, with address mapping explicitly marked unavailable. Existing iOS crash triage uses
build-matched source lines and function names when present.

### Inventory mobile credentials, endpoints and TLS pins (v1.8)

- `scan_secrets(scan_id, platform, path_glob?, include_identifiers=true, include_entropy=true, classification?, offset=0, limit=100)`
  reports masked candidate credentials, restricted API keys, public identifiers, key material,
  keystore files and opaque strings with confidence and deduplicated archive locations.
- `inventory_endpoints(scan_id, platform, query?, path_glob?, offset=0, limit=100)` inventories
  HTTP(S) URLs, candidate hosts and relative API routes. URL credentials and query values are
  excluded. Source offsets are member-relative. Decoded structured values use field names.
- `inventory_tls_pins(scan_id, platform, peer_scan_id?)` reads declared ATS and Android network
  security pin sets, inherited domains, SPKI hashes and expiration where applicable. Supply
  the opposite-platform scan to compare pinned domain coverage.
- `export_secret_register(scan_id, platform, dest_path, path_glob?)` explicitly writes a
  restricted JSON register containing full candidate values to a new local file.
- `export_revocation_csv(scan_id, platform, dest_path, path_glob?)` explicitly writes a
  restricted credential-candidate CSV. Both exports use owner-only file permissions and
  return file metadata through MCP.

Candidate findings are heuristic and do not establish credential validity or reachability.
The pin inventory covers declared platform configuration. Programmatic pinning requires
separate analysis. Scan responses include coverage and budget limits for large archives.

### Cross-platform scan discovery and comparison (v1.8)

- `list_mobile_scans(platform?, app_name?, bundle_or_package?, version?, since?, status?, offset=0, limit=100)`
  lists both platforms with app identity, version, hash and protection hints. The existing
  `list_scans` and `list_android_scans` tools also accept filters and a limit.
- `find_latest_app_pair(app_name?, version?, bundle_or_package?, platforms?, ios_bundle_id?, android_package?)`
  selects the newest complete group of ready scans with a shared identity and exact version.
  A single bundle/package ID can anchor selection of the matching counterpart. Explicit platform
  IDs also support apps with different display names. If no matching pair
  exists, the result includes the latest individual candidates.
- `get_protection_profile(scan_id, platform?)` reports observed Projprt and ToolChecker artifacts,
  Flutter/Dart versions and snapshot symbol variants, debug files, resource-name obfuscation
  candidates, Android debuggable and iOS FairPlay encryption and signing entitlement metadata.
- `compare_scans(a, b, platform_a?, platform_b?, sections?, limit=100, path_glob_a?, path_glob_b?)`
  compares scans in the direction A to B. Select endpoints, secrets, symbols, TLS pins, plist
  keys or signing. Diffs include counts, bounded evidence and the coverage of each inventory.
  Credential values remain masked and plist comparisons include key names only.

Protection indicators are static observations. A missing indicator may reflect a stripped or
unsupported artifact. Resource filename obfuscation is a heuristic. iOS signing information
is read from embedded metadata, including BER-encoded CMS signer identifiers and provisioning
certificate fingerprints. Android signature verification uses the existing verifier.

### Inspect Android ELF native libraries (v1.8)

Use these read-only tools with any uploaded Android APK or AAB. ELF members are discovered
from their binary headers, including native libraries stored under module or asset paths.

- `list_elf_members(apk_id, query?, abi?, architecture?, offset=0, limit=100, include_hashes=false)`
  inventories ELF architectures, ABI paths, sizes, header metadata and optional SHA-256 hashes.
- `get_elf_info(apk_id, member, abi?)` reports the build ID, ELF type, image base, entry point,
  program headers, sections, dynamic dependencies, imports/exports, stripping status, and
  static RELRO, stack execution and stack-protection indicators.
- `list_native_functions(apk_id, member, abi?, query?, kind="defined", include_unwind=true, offset=0, limit=100)`
  enumerates defined functions, imported names or exports. It uses symbol tables and available
  ELF unwind tables. Recovered starts without an original name use `sub_<address>` labels and
  report their source and range confidence. Imports have no defined code address.
- `disassemble_native(apk_id, member, address?, name?, abi?, count=32, address_kind="virtual", runtime_base?, mode="auto")`
  decodes instructions using Capstone for the ELF architecture. Address modes include virtual,
  file offset, image offset and runtime address with a load base. On 32-bit ARM, select
  `arm` or `thumb` if the binary provides insufficient mode evidence.
- `get_elf_strings(apk_id, member, abi?, query?, min_length=4, encoding="all", section?, scope="all", offset=0, limit=100)`
  returns masked ASCII and ASCII-compatible UTF-16 string candidates, exact file offsets, mapped virtual addresses
  and section names. Follow `next_offset` for more results.

Use an exact archive member path when the same library exists in multiple ABIs. The decoder
operates on bytes without executing the uploaded library. Stripped binaries may lack sufficient
metadata to recover every function boundary or original name. Use the existing Flutter/Dart
tools for individual Dart AOT functions in a recognized Flutter snapshot.

### Inspect IPA Mach-O binaries and signatures from MCP

Phase 1 adds read-only inspection of existing uploaded IPA archives (no re-upload
or re-analysis required):

- `list_macho_members(ipa_id, query?, limit=50, offset=0, include_hashes=false)`
  inventories the main executable, frameworks, dylibs and app extensions, including
  all Mach-O architecture slices and their UUIDs. Enable hashes for the returned page.
- `get_macho_info(ipa_id, member?)` returns the complete binary SHA-256 and each
  slice's SHA-256, UUID, image base, encryption indicator and signature location.
- `inspect_code_signature(ipa_id, member?, architecture?, code_slot_offset=0,
  code_slot_limit=16, include_hashes=true, include_raw_der=false)` decodes embedded
  CodeDirectories and their special/code hash slots, signature identifier, Team ID,
  CDHash, plist and DER entitlements, CMS certificates and matched signer identities.
  It describes signature metadata independently of signature trust validation.

Use the `member` path from the inventory, a path relative to the app bundle such
as `Frameworks/Example.framework/Example`, or omit it for the main executable.
Code slot hashes and inventory results are paginated. Restart the MCP client and
rebuild the API service after updating this release.

### Analyze embedded Mach-O functions from MCP (Phase 2)

Use `list_macho_members` to find a framework, dylib, extension or executable,
then supply its archive path (or path relative to the main `.app`) to the
existing tools:

- `list_functions(ipa_id, query?, limit=50, member?, architecture?,
  slice_offset?, offset=0)` builds a lazy per-member function index with
  Objective-C methods, code symbols and unnamed `LC_FUNCTION_STARTS` entries.
  Follow `next_offset` to page through the results.
- `get_function_detail(ipa_id, address, include_assembly=false, member?,
  architecture?, slice_offset?)` runs radare2 and Ghidra on the selected image
  and resolves callers and calls using that image's function index.

Reuse the `member`, `architecture` and `slice_offset` returned by the list tool.
Addresses are the unslid Mach-O VM addresses of the selected slice. ARM64 and
ARM64e are preferred by default; x86_64 simulator slices can also be selected.
The index, binary cache and decompilation cache are isolated by IPA, member and
slice, even when two frameworks use the same function address. Omitting the
member and architecture retains the existing main executable/Flutter workflow.
Existing uploads are supported without reanalysis.

### Automatically symbolicate iOS crashes from MCP (Phase 3)

`triage_ios_crash(capture_id?, report_path?, ipa_id?, report_id?, report_name?,
refresh_reports=true, max_frames=12, timeout_seconds=180)` analyzes either a saved
USB log capture or a local `.ips` / translated `.crash` file. For example:

> Triage the latest crash from my capture of com.amkcambodia.mobilebankingUAT.
> Find the matching IPA build and decompile the faulting function.

The capture path caches complete bundle-verified reports on the USB host and
selects a report by its reproduction timestamp and observed process ID. If no
complete report belongs to the capture window, the tool returns available report
IDs for explicit selection. Previously saved reports can be analyzed with
`refresh_reports=false` even when the iPhone is disconnected. Restart the host
bridge after updating to enable full report retrieval.

The tool searches Mach-O build UUIDs across uploaded IPAs, using the report's
architecture and member path to distinguish matches. `ipa_id` can resolve
ambiguous builds. It translates report image offsets to the matching slice's
unslid VM addresses, resolves functions from the existing per-member index,
and decompiles the faulting function or the closest verified app context. The
report identifies PC alignment, trap, memory-access and termination evidence.
Function names come from the binary's retained symbols and function starts;
source-level line numbers generally require matching debug symbols. A report
with unmatched UUIDs remains unresolved rather than being matched by filename.

### Inspect and compare installed iPhone apps from MCP (Phase 4)

Restart `./run-host-services.sh 2` and reconnect the MCP client. The tools use
USB installation proxy for installed-app metadata and the device's AFC2 service
(`com.apple.afc2`) for package bytes when it is available. They only open files
in the selected app bundle for reading; no app launch or injection is needed.
Standard AFC/House Arrest does not provide arbitrary installed package access.

- `get_installed_app_info(bundle_id, device_id?, member?, include_hashes=true)`
  returns installed metadata, executable path, SHA-256, UUIDs and signatures.
  Set `include_hashes=false` to inspect just headers and signing ranges.
- `get_device_file_slice(bundle_id, path?, offset=0, length=4096, device_id?)`
  reads up to 64 KiB from a package-relative file, returning base64 and a hash.
- `compare_installed_app(bundle_id, ipa_id, device_id?, member?, device_member?)`
  compares exact hashes, slices, signing identifiers, Team IDs, entitlements,
  signature slots and CMS identities. If filesystem access is unavailable, the
  comparison returns partial metadata with the reason rather than inferred differences.

### Automated crash investigation from MCP (Phase 5)

`investigate_ios_crash(bundle_id?, capture_id?, report_path?, ipa_id?, device_id?,
report_id?, duration_seconds=60, wait_seconds=20, stop_capture=false,
refresh_reports=true, compare_installed=true)` orchestrates the earlier phases.
Tell the agent:

> Investigate the crash in com.amkcambodia.mobilebankingUAT. Capture logs, tell me
> when to open the app, resolve the faulting function, compare the installed
> binary against the matching uploaded IPA, and explain the likely cause.

The first call starts a USB capture and returns its ID immediately. The agent
asks you to reproduce the issue, then calls the same tool with `capture_id`.
It waits while recording, or stops the capture when `stop_capture=true` is
specified after reproduction. It selects the relevant crash report, resolves
binary UUIDs, symbolicates and decompiles the fault, and compares the installed
main executable and relevant embedded image with the matched IPA. Log evidence,
exception mechanism, signing differences and incomplete stages are returned
in one result. Existing captures and local `.ips`/`.crash` reports can also be
investigated. The tool preserves partial evidence if a matching upload, crash
report or AFC2 access is unavailable. Signing differences alone do not establish
causation. Restart the MCP client to discover the workflow.

### Capture iPhone app logs from an MCP agent

With the USB iPhone connected and trusted, restart the host bridge with
`./run-host-services.sh 2` and reconnect your MCP client so it discovers the new
tools. For example, tell the agent:

> Capture logs for com.amkcambodia.mobilebankingUAT. Tell me when to open the
> app, wait while I reproduce the problem, then explain what failed using the
> logs and any matching crash reports.

The agent starts a timed background capture with `start_iphone_log_capture`
(default 60 seconds, adjustable from 5 to 180 seconds), asks you to open the
app and calls `search_iphone_logs` with a wait interval. It can search messages
and errors, paginate by sequence number, fetch bundle-matched saved crash
reports, or stop the capture after reproduction. If multiple iPhones are
connected, `list_iphone_log_devices` supplies the device ID to use.

Completed MCP captures keep app-matched lines in the host's private
`frida-bridge/.iphone-log-captures/` directory (override with
`IPHONE_LOG_CAPTURE_DIR`). `list_iphone_log_captures` can find them again by
bundle ID, even after restarting the MCP client or host bridge. Browser console
history is stored in the browser. Each MCP capture ends at the requested time
or at a 24 MiB collection limit, and reports the reason if it finishes early.
App matching uses the bundle ID, resolved executable and process IDs. A missing
log or crash report is not proof that the app is healthy.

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
