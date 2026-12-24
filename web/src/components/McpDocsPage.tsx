import { useState, type ReactNode } from "react";

const VENV_PYTHON = "/path/to/IllGoDeObThem/mcp-server/.venv/bin/python";
const SERVER_PY = "/path/to/IllGoDeObThem/mcp-server/server.py";

const DESKTOP_CONFIG = `{
  "mcpServers": {
    "iosdeob": {
      "command": "${VENV_PYTHON}",
      "args": ["${SERVER_PY}"]
    }
  }
}`;

const CODE_CONFIG = DESKTOP_CONFIG;

const CLI_CONFIG = `claude mcp add iosdeob \\
  ${VENV_PYTHON} \\
  ${SERVER_PY}`;

const GENERIC_CONFIG = `{
  "iosdeob": {
    "command": "${VENV_PYTHON}",
    "args": ["${SERVER_PY}"]
  }
}`;

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  }
  return (
    <button className="docs-copy-btn" onClick={copy}>
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

function CodeBlock({ text, fileTag }: { text: string; fileTag?: string }) {
  return (
    <div className="docs-code-wrap">
      {fileTag && <span className="file-tag">{fileTag}</span>}
      <pre className="code-block docs-code">{text}</pre>
      <CopyButton text={text} />
    </div>
  );
}

function ToolRow({
  tag,
  tagLabel,
  name,
  args,
  children,
}: {
  tag: "reads" | "writes" | "compute";
  tagLabel?: string;
  name: string;
  args: string;
  children: ReactNode;
}) {
  return (
    <div className="docs-tool">
      <div className="docs-tool-sig">
        <span className={`docs-tool-tag ${tag}`}>{tagLabel ?? (tag === "compute" ? "runs r2 + ghidra" : tag)}</span>
        <span className="mono">
          {name}
          <span className="docs-tool-args">{args}</span>
        </span>
      </div>
      <div className="docs-tool-desc">{children}</div>
    </div>
  );
}

const SECTIONS = [
  ["architecture", "How it fits together"],
  ["prerequisites", "Prerequisites"],
  ["tools", "Tool reference"],
  ["setup-desktop", "Claude Desktop"],
  ["setup-code", "Claude Code"],
  ["setup-other", "Other MCP clients"],
  ["examples", "Example prompts"],
  ["troubleshooting", "Troubleshooting"],
  ["security", "Scope & security"],
] as const;

export default function McpDocsPage() {
  return (
    <div className="docs-page">
      <nav className="docs-toc">
        <div className="panel-heading">On this page</div>
        {SECTIONS.map(([id, label]) => (
          <a key={id} href={`#docs-${id}`}>
            {label}
          </a>
        ))}
      </nav>

      <div className="docs-content">
        <div className="docs-hero">
          <span className="eyebrow">IllGoDeObThem · Model Context Protocol</span>
          <h1>Let an AI agent analyze apps and live iPhone logs</h1>
          <p className="docs-lede">
            The IllGoDeObThem MCP server exposes this stack — file trees, Objective-C and DEX classes, and on-demand
            Ghidra/JADX decompilation — through tools any MCP-compatible agent can call. Upload an{" "}
            <span className="mono">.ipa</span> or <span className="mono">.apk</span>, then ask it what the app
            actually does.
          </p>
          <div className="docs-chips">
            <span className="chip-static">Static &amp; live log tools</span>
            <span className="chip-static">stdio transport</span>
            <span className="chip-static">localhost:8080 / 5577</span>
            <span className="chip-static">no auth · local only</span>
          </div>
        </div>

        <section id="docs-architecture" className="docs-section">
          <h2>How it fits together</h2>
          <p className="muted">
            The MCP server is a plain Python process that runs on your Mac — not inside Docker. Your AI client
            launches it over stdio, and it makes the same HTTP calls to this API that your browser makes right now.
          </p>
          <div className="docs-flow">
            <div className="docs-flow-box">
              <span className="k">Your AI client</span>
              <span className="v">Claude Desktop / Code / Cursor…</span>
            </div>
            <div className="docs-flow-arrow">→</div>
            <div className="docs-flow-box">
              <span className="k">stdio subprocess</span>
              <span className="v accent">mcp-server/server.py</span>
            </div>
            <div className="docs-flow-arrow">→</div>
            <div className="docs-flow-box">
              <span className="k">HTTP · localhost:8080</span>
              <span className="v teal">IllGoDeObThem API</span>
            </div>
            <div className="docs-flow-arrow">→</div>
            <div className="docs-flow-box">
              <span className="k">Docker Compose stack</span>
              <span className="v">worker · radare2 · Ghidra · JADX</span>
            </div>
          </div>
          <p className="muted">
            The MCP server uses the analysis REST API and the USB host bridge on localhost:5577 for live iPhone logs.
          </p>
        </section>

        <section id="docs-prerequisites" className="docs-section">
          <h2>Prerequisites</h2>
          <ol className="docs-steps">
            <li>
              <strong>This Docker stack is running.</strong> From the project root:
              <CodeBlock text="docker compose up -d" />
              Confirm it: <span className="mono">curl http://localhost:8080/api/health</span> should return{" "}
              <span className="mono">{`{"status":"ok"}`}</span>.
            </li>
            <li>
              <strong>The MCP server has a virtualenv set up.</strong> From the project root, one time:
              <CodeBlock text={`cd mcp-server\npython3 -m venv .venv\n.venv/bin/pip install -r requirements.txt`} />
            </li>
          </ol>
          <div className="notice">
            <strong>Replace <span className="mono">/path/to/IllGoDeObThem</span> below</strong> with wherever you actually
            cloned this repo (run <span className="mono">pwd</span> from the project root to get it) — the same
            absolute path is used everywhere below, for every client.
          </div>
        </section>

        <section id="docs-tools" className="docs-section">
          <h2>Tool reference</h2>
          <p className="muted">
            iOS tools address a scan by <span className="mono">ipa_id</span> (from{" "}
            <span className="mono">upload_ipa</span> or <span className="mono">list_scans</span>); Android tools use{" "}
            <span className="mono">apk_id</span> (from <span className="mono">upload_apk</span> or{" "}
            <span className="mono">list_android_scans</span>). Search tools are paginated — a query always returns a
            capped, summarized page, never a whole binary's data at once.
          </p>

          <div className="docs-tool-group">
            <div className="tool-group-label">Mobile scan artifacts</div>
            <ToolRow tag="reads" name="get_artifact_metadata" args="(scan_id, platform)">
              Archive SHA-256, size, application identity and version. Use ios or android as the platform.
            </ToolRow>
            <ToolRow tag="reads" name="get_artifact_hashes" args="(scan_id, platform)">
              Original archive integrity metadata.
            </ToolRow>
            <ToolRow tag="reads" name="get_archive_manifest" args="(scan_id, platform, cursor=0, limit=200, path?, glob?, include_hashes=false)">
              Actual ZIP entries, with optional member hashes. Follow next_cursor until null.
            </ToolRow>
            <ToolRow tag="writes" tagLabel="exports" name="download_artifact" args="(scan_id, platform, dest_path?)">
              Export the complete original archive to the MCP host and verify its SHA-256.
            </ToolRow>
            <ToolRow tag="writes" tagLabel="exports" name="download_archive_member" args="(scan_id, platform, path, dest_path?, offset?, length?)">
              Export a single file or a member-relative byte range to the MCP host.
            </ToolRow>
            <ToolRow tag="reads" name="search_artifact" args="(scan_id, platform, query_regex, literal=false, path_glob?, …)">
              Search member contents with offsets, native virtual addresses, deduplicated locations and masked secret-like values.
            </ToolRow>
            <ToolRow tag="reads" name="search_strings" args="(scan_id, platform, category=all, query?, path_glob?, …)">
              Extract strings or presets for URLs, hosts, cloud keys, PEM blocks, JWTs, storage keys and high-entropy candidates.
            </ToolRow>
            <ToolRow tag="reads" name="find_high_entropy_blobs" args="(scan_id, platform, path_glob?, min_length=64, min_entropy=3.5, …)">
              Locate opaque Base64-like or hex strings with entropy, length and masked evidence.
            </ToolRow>
            <ToolRow tag="reads" name="read_binary_slice" args="(scan_id, platform, path, offset=0, length=256)">
              Read exact member bytes as hex, with native segment mappings when available.
            </ToolRow>
            <ToolRow tag="reads" name="get_scan_artifact_summary" args="(scan_id, platform)">
              Summarize archive entries, extensions, ABIs, frameworks, debug files and potential protected containers.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Flutter and Dart AOT</div>
            <ToolRow tag="reads" name="get_flutter_info" args="(scan_id, platform, member?, architecture?, slice_offset?)">
              Discover snapshot libraries, symbol sets, Dart and Flutter versions when available, and debug file hints.
            </ToolRow>
            <ToolRow tag="reads" name="list_flutter_functions" args="(scan_id, platform, member?, architecture?, query?, offset=0, limit=50)">
              Index legacy and unified Dart snapshot functions. Recover names where possible and follow next_offset.
            </ToolRow>
            <ToolRow tag="compute" tagLabel="analyzes AOT" name="get_flutter_function" args="(scan_id, platform, member?, architecture?, address?, name?)">
              Resolve a function by address or name, with Dart and native decompilation when supported.
            </ToolRow>
            <ToolRow tag="reads" name="list_flutter_strings" args="(scan_id, platform, member?, architecture?, query?, offset=0, limit=50)">
              Search decoded Dart object-table strings with masking and matching literal byte offsets.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Package security</div>
            <ToolRow tag="reads" name="get_android_manifest_xml" args="(apk_id, module=base)">
              Full manifest XML, application flags, exported components, permissions, intent filters and resolved configuration references.
            </ToolRow>
            <ToolRow tag="reads" name="get_android_resources" args="(apk_id, query?, type?, offset=0, limit=50)">
              Search compiled resource names, IDs, values and archive paths.
            </ToolRow>
            <ToolRow tag="reads" name="read_android_resource_xml" args="(apk_id, path)">
              Decode binary resource XML, including obfuscated filenames and AAB protobuf XML.
            </ToolRow>
            <ToolRow tag="reads" name="verify_android_signature" args="(apk_id)">
              Verify APK signing schemes and signer certificate/public-key fingerprints with apksigner.
            </ToolRow>
            <ToolRow tag="reads" name="get_provisioning_profile" args="(ipa_id, path?)">
              Decode the embedded provisioning profile and verify its CMS content signature.
            </ToolRow>
            <ToolRow tag="reads" name="get_ios_package_security" args="(ipa_id)">
              Read App Transport Security, Firebase configuration and decoded DartDefines with masking.
            </ToolRow>
            <ToolRow tag="reads" name="search_plists" args="(ipa_id, keys?, path_glob?, offset=0, limit=50)">
              Search nested keys in shipped XML and binary plists.
            </ToolRow>
            <ToolRow tag="reads" name="decode_plist_value" args="(ipa_id, path, key, encoding=auto)">
              Decode an exact plist value, Base64 or DartDefines with credential masking.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Debug symbols and symbolication</div>
            <ToolRow tag="reads" name="list_symbol_files" args="(scan_id, platform, query?, include_embedded=true, offset=0, limit=100)">
              Inventory shipped and embedded debug artifacts with sizes and build identities.
            </ToolRow>
            <ToolRow tag="reads" name="parse_symbols" args="(scan_id, path, platform, query?, architecture?, offset=0, limit=200)">
              Recover function names, source paths, developer build locations and security-related symbols.
            </ToolRow>
            <ToolRow tag="reads" name="summarize_debug_exposure" args="(scan_id, platform, include_embedded=true)">
              Summarize debug exposure, project-associated symbols and per-file coverage.
            </ToolRow>
            <ToolRow tag="reads" name="symbolicate" args="(scan_id, addresses, platform, member?, symbol_path?, address_kind=virtual, runtime_base?)">
              Resolve virtual, image-relative or relocated runtime addresses to build-matched functions and source lines.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Security inventories</div>
            <ToolRow tag="reads" name="scan_secrets" args="(scan_id, platform, path_glob?, classification?, offset=0, limit=100)">
              Masked credential and identifier candidates, confidence, deduplication and source locations.
            </ToolRow>
            <ToolRow tag="reads" name="inventory_endpoints" args="(scan_id, platform, query?, path_glob?, offset=0, limit=100)">
              Inventory URLs, hosts and relative routes with credential-safe paths and source offsets.
            </ToolRow>
            <ToolRow tag="reads" name="inventory_tls_pins" args="(scan_id, platform, peer_scan_id?)">
              Inspect declared iOS and Android SPKI pin sets and optionally compare pinned domains.
            </ToolRow>
            <ToolRow tag="writes" name="export_secret_register" args="(scan_id, platform, dest_path, path_glob?)">
              Save an explicit owner-only JSON register containing full candidate values.
            </ToolRow>
            <ToolRow tag="writes" name="export_revocation_csv" args="(scan_id, platform, dest_path, path_glob?)">
              Save an explicit owner-only CSV of credential and revocation candidates.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Cross-platform scan workflow</div>
            <ToolRow tag="reads" name="list_mobile_scans" args="(platform?, app_name?, bundle_or_package?, version?, since?, status?, offset=0, limit=100)">
              Discover both platforms with identity, version, hash and protection hints.
            </ToolRow>
            <ToolRow tag="reads" name="find_latest_app_pair" args="(app_name?, version?, bundle_or_package?, platforms?, ios_bundle_id?, android_package?)">
              Select the newest complete group with matching app identity and exact version.
            </ToolRow>
            <ToolRow tag="reads" name="get_protection_profile" args="(scan_id, platform?)">
              Inspect protection artifacts, Flutter snapshot variants, debug files, encryption and security flags.
            </ToolRow>
            <ToolRow tag="reads" name="compare_scans" args="(a, b, platform_a?, platform_b?, sections?, limit=100)">
              Compare masked credentials, endpoints, symbols, TLS pins, plist keys and signing metadata.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Android ELF native libraries</div>
            <ToolRow tag="reads" name="list_elf_members" args="(apk_id, query?, abi?, architecture?, offset=0, limit=100, include_hashes=false)">
              Discover ELF binaries across APK and AAB paths with architecture, ABI and optional hashes.
            </ToolRow>
            <ToolRow tag="reads" name="get_elf_info" args="(apk_id, member, abi?)">
              Inspect ELF build identity, segments, sections, dynamic dependencies, symbols and hardening indicators.
            </ToolRow>
            <ToolRow tag="reads" name="list_native_functions" args="(apk_id, member, abi?, query?, kind=defined, include_unwind=true, offset=0, limit=100)">
              List exported, imported and unwind-derived functions with virtual addresses and source confidence.
            </ToolRow>
            <ToolRow tag="reads" name="disassemble_native" args="(apk_id, member, address?, name?, count=32, address_kind=virtual, runtime_base?, mode=auto)">
              Decode executable instructions using the member architecture and mapped ELF addresses.
            </ToolRow>
            <ToolRow tag="reads" name="get_elf_strings" args="(apk_id, member, abi?, query?, min_length=4, encoding=all, section?, scope=all, offset=0, limit=100)">
              Search masked ASCII and UTF-16 strings with exact member offsets and mapped addresses.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">iOS scans</div>
            <ToolRow tag="writes" name="upload_ipa" args="(file_path, wait=true, timeout_seconds=300)">
              Uploads a local .ipa and blocks until extraction finishes (or fails/times out), returning the scan
              record.
            </ToolRow>
            <ToolRow tag="reads" name="list_scans" args="(app_name?, bundle?, version?, since?, status?, limit?, platform=ios)">
              Every .ipa previously uploaded, most recent first.
            </ToolRow>
            <ToolRow tag="reads" name="get_scan_info" args="(ipa_id)">
              Status plus the full extraction/disassembly job history.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">iOS bundle contents</div>
            <ToolRow tag="reads" name="list_files" args="(ipa_id, query?, limit=50, cursor=0, path?, glob?, recursive=true)">
              Search the bundle tree by substring, directory or glob. Follow next_cursor and use recursive=false for direct children.
            </ToolRow>
            <ToolRow tag="reads" name="read_file" args="(ipa_id, path)">
              Text and plists come back in full; large/binary files as a hex preview + metadata. Image bytes are
              never returned.
            </ToolRow>
            <ToolRow tag="reads" name="get_info_plist" args="(ipa_id)">
              Parsed Info.plist — bundle id, permission usage strings, URL schemes.
            </ToolRow>
            <ToolRow tag="reads" name="get_entitlements" args="(ipa_id)">
              Parsed code-signing entitlements — app groups, keychain access, associated domains.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">iOS code</div>
            <ToolRow tag="reads" name="list_classes" args="(ipa_id, query?, limit=50)">
              Search Objective-C classes by name — returns a compact summary per class.
            </ToolRow>
            <ToolRow tag="reads" name="get_class" args="(ipa_id, class_name)">
              Full interface: every method (with address), property, ivar offset, and protocol.
            </ToolRow>
            <ToolRow tag="reads" name="list_functions" args="(ipa_id, query?, limit=50, member?, architecture?, slice_offset?, offset=0)">
              Search known functions. Pass a Mach-O member path to index an embedded framework, dylib or extension, including unnamed function starts.
            </ToolRow>
            <ToolRow tag="compute" name="get_function_detail" args="(ipa_id, address, include_assembly=false, member?, architecture?, slice_offset?)">
              Disassemble and decompile a function with Ghidra, including calls and direct callers. Reuse the member and slice from the function list to keep embedded binary results isolated.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Mach-O and code signatures</div>
            <ToolRow tag="reads" name="list_macho_members" args="(ipa_id, query?, limit=50, offset=0, include_hashes=false)">
              Inventory the main binary, embedded frameworks, dylibs and extensions by archive path, architecture and UUID.
            </ToolRow>
            <ToolRow tag="reads" name="get_macho_info" args="(ipa_id, member?)">
              Return the complete member and per-architecture SHA-256, Mach-O UUID, image base and signature location. Omit member for the main executable.
            </ToolRow>
            <ToolRow tag="reads" name="inspect_code_signature" args="(ipa_id, member?, architecture?, code_slot_offset=0, code_slot_limit=16, include_hashes=true, include_raw_der=false)">
              Inspect primary and alternate CodeDirectories, identifiers, team ID, CDHash, slot hashes, XML and DER entitlements, CMS certificates and signing identities. This reports embedded metadata.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">iPhone app logs (USB)</div>
            <p className="muted">Start the host bridge with <span className="mono">./run-host-services.sh 2</span>, connect and trust your iPhone, and restart the MCP client after updating.</p>
            <ToolRow tag="reads" name="list_iphone_log_devices" args="()">
              List connected USB iPhones and their device IDs.
            </ToolRow>
            <ToolRow tag="writes" name="start_iphone_log_capture" args="(bundle_id, duration_seconds=60, device_id?)">
              Starts a background capture and returns its ID. Open the app when the agent tells you the capture is active.
            </ToolRow>
            <ToolRow tag="reads" name="search_iphone_logs" args="(capture_id, query?, errors_only=false, wait_seconds=0, after_seq=0, limit=80)">
              Wait for reproduction, search the app's messages and errors, and read sequence-numbered evidence. Repeat with next_after_seq to page.
            </ToolRow>
            <ToolRow tag="reads" name="list_iphone_log_captures" args="(bundle_id?, limit=20)">
              Find live or saved captures for a bundle ID.
            </ToolRow>
            <ToolRow tag="writes" name="stop_iphone_log_capture" args="(capture_id)">
              Stops capture early while retaining its logs for later investigation.
            </ToolRow>
            <ToolRow tag="reads" name="get_iphone_log_crash_reports" args="(capture_id, limit=3)">
              Read crash report excerpts and save the complete bundle-matched reports for later symbolication.
            </ToolRow>
            <ToolRow tag="compute" tagLabel="symbolication + Ghidra" name="triage_ios_crash" args="(capture_id?, report_path?, ipa_id?, report_id?, report_name?, refresh_reports=true, max_frames=12)">
              Automatically select the crash report for a capture, or read a local .ips/.crash file. Match exact Mach-O UUIDs across uploaded IPAs, rebase addresses, identify functions, decompile the faulting site or app context, and explain the exception evidence.
            </ToolRow>
            <ToolRow tag="compute" tagLabel="full investigation" name="investigate_ios_crash" args="(bundle_id?, capture_id?, report_path?, ipa_id?, device_id?, report_id?, stop_capture=false, compare_installed=true)">
              Start a capture, wait for reproduction, then automatically assemble log evidence, crash symbolication, decompilation and installed-vs-uploaded signing differences. Continue with the returned capture ID.
            </ToolRow>
            <ToolRow tag="reads" name="get_installed_app_info" args="(bundle_id, device_id?, member?, include_hashes=true)">
              Read installed package metadata and, when AFC2 is available, exact executable hashes and signing details.
            </ToolRow>
            <ToolRow tag="reads" name="get_device_file_slice" args="(bundle_id, path?, offset=0, length=4096, device_id?)">
              Read a bounded byte range from a regular installed package file using AFC2.
            </ToolRow>
            <ToolRow tag="reads" name="compare_installed_app" args="(bundle_id, ipa_id, device_id?, member?, device_member?)">
              Compare installed and uploaded Mach-O hashes, UUIDs, CodeDirectory identity, Team ID, signature slots and entitlements.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Saved WebDeOb reports</div>
            <ToolRow tag="reads" name="list_webdeob_captures" args="(limit=20, offset=0)">
              List saved website captures and their IDs.
            </ToolRow>
            <ToolRow tag="reads" name="get_webdeob_report" args="(capture_id, section=overview, limit=30, offset=0)">
              Read the overview or paginate through static references, runtime requests, and possible credential findings.
            </ToolRow>
          </div>
          <div className="docs-tool-group">
            <div className="tool-group-label">Android scans</div>
            <ToolRow tag="writes" name="upload_apk" args="(file_path, wait=true, timeout_seconds=600)">
              Uploads a local .apk or .aab and blocks until extraction/parsing finishes (or fails/times out), returning the
              scan record.
            </ToolRow>
            <ToolRow tag="reads" name="list_android_scans" args="(app_name?, package?, version?, since?, status?, limit?, platform=android)">
              Every APK or AAB previously uploaded, most recent first.
            </ToolRow>
            <ToolRow tag="reads" name="get_android_scan_info" args="(apk_id, include_security=true)">
              Status, analysis job history and package-security flags and signer fingerprints.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Android bundle &amp; manifest</div>
            <ToolRow tag="reads" name="list_android_files" args="(apk_id, query?, limit=50, cursor=0, path?, glob?, recursive=true)">
              Search the APK or AAB tree by substring, directory or glob. Follow next_cursor and use recursive=false for direct children.
            </ToolRow>
            <ToolRow tag="reads" name="read_android_file" args="(apk_id, path)">
              Text/XML/JSON come back in full; large/binary files as a hex preview + metadata. Image bytes are never
              returned.
            </ToolRow>
            <ToolRow tag="reads" name="get_android_manifest" args="(apk_id)">
              Parsed AndroidManifest.xml — package, version, SDK levels, permissions, components.
            </ToolRow>
          </div>

          <div className="docs-tool-group">
            <div className="tool-group-label">Android code</div>
            <ToolRow tag="compute" tagLabel="Dart AOT" name="list_android_flutter_functions" args="(apk_id, member, query?, limit=50, offset=0)">
              Search by name or hex address. Use the full libapp.so path from list_android_files for the desired module and ABI.
            </ToolRow>
            <ToolRow tag="compute" tagLabel="native code" name="get_android_flutter_function" args="(apk_id, member, address, include_assembly=false)">
              Read pseudo-C, direct references and optional assembly from the same library.
            </ToolRow>
            <ToolRow tag="reads" name="list_android_classes" args="(apk_id, query?, limit=50, offset=0)">
              Search DEX classes by name server-side — returns a compact, paginated summary per class.
            </ToolRow>
            <ToolRow tag="reads" name="get_android_class" args="(apk_id, class_name)">
              Full class metadata: superclass, interfaces, access flags, and every method and field.
            </ToolRow>
            <ToolRow
              tag="compute"
              tagLabel="runs JADX + apktool"
              name="decompile_android_class"
              args="(apk_id, class_name)"
            >
              The main event: decompiles one class on demand, returning JADX Java and apktool smali side by side.
              Cached after the first call.
            </ToolRow>
          </div>
        </section>

        <section id="docs-setup-desktop" className="docs-section">
          <h2>Claude Desktop</h2>
          <div className="docs-client-card">
            <h3>claude_desktop_config.json</h3>
            <ol className="docs-steps">
              <li>
                <strong>Open the config file</strong>
                <div className="file-tag">~/Library/Application Support/Claude/claude_desktop_config.json</div>
              </li>
              <li>
                <strong>Add an mcpServers key</strong> alongside whatever's already there — don't replace existing
                keys:
                <CodeBlock text={DESKTOP_CONFIG} />
              </li>
              <li>
                <strong>Quit Claude Desktop fully</strong> (⌘Q, not just close the window) and reopen it.
              </li>
            </ol>
            <div className="notice">
              <strong>If nothing shows up:</strong> some Desktop builds register MCP servers through a Settings →
              Connectors UI instead of reading this file directly. If restarting doesn't surface an "iosdeob"
              connector, look there and paste the same command + args.
            </div>
          </div>
        </section>

        <section id="docs-setup-code" className="docs-section">
          <h2>Claude Code</h2>
          <div className="docs-client-card">
            <h3>Project-level .mcp.json</h3>
            <p className="muted">Create this file at the root of a project, or merge the key into an existing one:</p>
            <CodeBlock text={CODE_CONFIG} fileTag=".mcp.json" />
          </div>
          <div className="docs-client-card">
            <h3>Or via the CLI</h3>
            <p className="muted">Equivalent, without hand-editing JSON:</p>
            <CodeBlock text={CLI_CONFIG} />
            <p className="muted">
              Run <span className="mono">claude mcp list</span> afterward to confirm it registered, and restart the
              session so the tools load.
            </p>
          </div>
        </section>

        <section id="docs-setup-other" className="docs-section">
          <h2>Other MCP clients</h2>
          <p className="muted">
            MCP is an open standard — Cursor, Windsurf, Zed, and others all speak it, and almost every one uses the
            same <span className="mono">command</span> + <span className="mono">args</span> shape, just in their own
            settings file. Check that client's MCP/tools settings for the file path, then paste in:
          </p>
          <CodeBlock text={GENERIC_CONFIG} />
          <p className="muted">
            Some clients want just the inner object (no <span className="mono">mcpServers</span> wrapper) under a
            server name you choose — the <span className="mono">command</span>/<span className="mono">args</span>{" "}
            pair is what actually matters.
          </p>
        </section>

        <section id="docs-examples" className="docs-section">
          <h2>Example prompts</h2>
          <p className="muted">
            Once connected, plain language is enough — the tool descriptions tell the model when to reach for each
            one.
          </p>
          <div className="docs-prompt-list">
            <div className="docs-prompt">
              List Mach-O members in this IPA, find the embedded framework, then inspect its architecture UUIDs, signing identifier, Team ID and entitlements.
            </div>
            <div className="docs-prompt">
              Capture logs for com.amkcambodia.mobilebankingUAT. Tell me when to open the app, wait while I reproduce the problem, then use triage_ios_crash to identify the failing function and explain the crash evidence.
            </div>
            <div className="docs-prompt">
              Upload ~/Downloads/MyApp.ipa to iosdeob and tell me what permissions it requests and why.
            </div>
            <div className="docs-prompt">
              List classes matching "Login" in that scan, then decompile whatever handles the submit button.
            </div>
            <div className="docs-prompt">
              Check get_entitlements — does this app declare any associated domains or iCloud containers?
            </div>
            <div className="docs-prompt">
              Search functions for "Biometric" and summarize how Face ID login is wired up.
            </div>
            <div className="docs-prompt">
              Upload ~/Downloads/MyApp.apk to the Android side and summarize its permissions and exported components.
            </div>
            <div className="docs-prompt">
              Search Android classes for "Login", then decompile the one that handles the submit button to Java.
            </div>
          </div>
        </section>

        <section id="docs-troubleshooting" className="docs-section">
          <h2>Troubleshooting</h2>
          <div className="docs-qa">
            <div className="docs-q">The client starts but no "iosdeob" tools appear</div>
            <div className="docs-a">
              Fully quit and reopen the client — most MCP clients only read config at launch. Then confirm the JSON
              is valid (a trailing comma is the usual culprit) and that both absolute paths exist on disk.
            </div>
          </div>
          <div className="docs-qa">
            <div className="docs-q">Every tool call fails immediately</div>
            <div className="docs-a">
              The Docker stack probably isn't running. Check <span className="mono">curl http://localhost:8080/api/health</span> —
              if that doesn't return <span className="mono">ok</span>, run <span className="mono">docker compose up -d</span> from
              the project root first.
            </div>
          </div>
          <div className="docs-qa">
            <div className="docs-q">upload_ipa / upload_apk times out on a large file</div>
            <div className="docs-a">
              Pass a longer <span className="mono">timeout_seconds</span>, or call it with{" "}
              <span className="mono">wait=false</span> and poll <span className="mono">get_scan_info</span> /{" "}
              <span className="mono">get_android_scan_info</span> until status is "ready".
            </div>
          </div>
          <div className="docs-qa">
            <div className="docs-q">get_function_detail's decompiled_code is empty</div>
            <div className="docs-a">
              Check <span className="mono">decompile_error</span> in the same response. The most common cause is an
              arm64e-only binary — pointer authentication on that slice isn't decoded, so decompilation for
              functions in it can come back empty even though disassembly still works.
            </div>
          </div>
        </section>

        <section id="docs-security" className="docs-section">
          <h2>Scope &amp; security</h2>
          <p className="muted">
            The default server connects to the local API and USB host bridge. Static uploads are analyzed without executing the binary. iPhone log tools observe the connected device and save app-matched captures on the Mac. Returned log messages are available to the connected MCP agent. The tools do not delete existing analysis data.
          </p>
        </section>
      </div>
    </div>
  );
}
