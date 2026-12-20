"""USB iOS logging through libimobiledevice, independent of Frida injection."""

import codecs
import json
import os
import re
import selectors
import shutil
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit


LOG_PREFIX = "/iphone-logs/"
LOCAL_ORIGINS = {
    f"http://{host}:{port}"
    for host in ("localhost", "127.0.0.1", "[::1]")
    for port in (8080, 5173)
}
LOCAL_ORIGINS.update(os.environ.get("IPHONE_LOG_ORIGINS", "").split())


def origin_allowed(handler):
    # Logs can contain private device data. Keep this separate from the
    # existing wildcard CORS for the Frida device picker.
    origin = handler.headers.get("Origin")
    host = handler.headers.get("Host", "").lower()
    port = os.environ.get("DEVICE_SERVER_PORT", "5577")
    return host in {f"localhost:{port}", f"127.0.0.1:{port}"} and (origin is None or origin in LOCAL_ORIGINS)


def send_json(handler, status, payload):
    body = json.dumps(payload).encode()
    handler.send_response(status)
    send_headers(handler, "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def send_headers(handler, content_type):
    handler.send_header("Content-Type", content_type)
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Vary", "Origin")
    origin = handler.headers.get("Origin")
    if origin in LOCAL_ORIGINS:
        handler.send_header("Access-Control-Allow-Origin", origin)


def command(name, *args, timeout=15):
    if not shutil.which(name):
        raise RuntimeError(f"{name} is missing. Install it with brew install libimobiledevice.")
    result = subprocess.run([name, *args], capture_output=True, text=True, errors="replace", timeout=timeout)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or f"{name} failed")
    return result.stdout


def devices():
    ids = command("idevice_id", "-l").splitlines()
    result = []
    for udid in (value.strip() for value in ids if value.strip()):
        try:
            name = command("idevice_id", udid, timeout=3).strip() or udid
        except (RuntimeError, subprocess.TimeoutExpired):
            name = udid
        result.append({"id": udid, "name": name})
    return result


def validate_device(body):
    udid = body.get("device_id", "")
    if not isinstance(udid, str) or not re.fullmatch(r"[a-fA-F0-9-]{8,80}", udid):
        raise ValueError("Select a connected USB iPhone.")
    return udid


def application_info(udid, bundle_id=None):
    """Query the USB device without attaching to or launching the app."""
    import frida
    from . import device_manager

    cancellable = frida.Cancellable()
    timer = threading.Timer(3, cancellable.cancel)
    timer.daemon = True
    timer.start()
    try:
        with cancellable:
            device = device_manager.get_manager().get_device_by_id(udid, timeout=1000)
            if device.type != "usb":
                raise RuntimeError("App detection requires the selected USB device.")
            if bundle_id:
                apps = device.enumerate_applications(identifiers=[bundle_id], scope="metadata")
                app = next((item for item in apps if item.identifier == bundle_id), None)
            else:
                app = device.get_frontmost_application()
            if not app or (not bundle_id and (not app.pid or app.identifier == "com.apple.springboard")):
                return None
            process_name = ""
            if app.pid:
                try:
                    processes = device.enumerate_processes(pids=[app.pid])
                    if processes:
                        process_name = processes[0].name
                except Exception:
                    # The app can exit between the app query and process lookup.
                    pass
            path = app.parameters.get("path", "") if bundle_id else ""
            executable_hint = Path(path).stem if isinstance(path, str) and path.endswith(".app") else ""
            result = {"identifier": app.identifier, "name": app.name, "pid": app.pid,
                      "processName": process_name}
            if bundle_id:
                result["executableHint"] = executable_hint
            return result
    except Exception as exc:
        raise RuntimeError(f"App detection unavailable: {exc}") from exc
    finally:
        timer.cancel()


def foreground_application(udid):
    return application_info(udid)


@contextmanager
def syslog_events(udid):
    """Yield stream events and always clean up the USB relay on exit."""
    if not shutil.which("idevicesyslog"):
        raise RuntimeError("Install libimobiledevice with brew install libimobiledevice.")
    process = subprocess.Popen(
        ["idevicesyslog", "-u", udid, "-x", "--no-colors"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )

    def events():
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            yield "started", ""
            while True:
                if not selector.select(timeout=1):
                    yield "heartbeat", ""
                    continue
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    tail = decoder.decode(b"", final=True)
                    if tail:
                        yield "log", tail
                    code = process.wait(timeout=5)
                    yield "ended", f"USB log stream ended (exit {code}). Check the device connection and trust prompt."
                    return
                yield "log", decoder.decode(chunk)

    iterator = events()
    try:
        yield iterator
    finally:
        iterator.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        process.stdout.close()


def stream(handler, udid):
    with syslog_events(udid) as events:
        try:
            handler.send_response(200)
            send_headers(handler, "application/x-ndjson")
            handler.end_headers()
            handler.connection.settimeout(5)

            def emit(kind, value=""):
                handler.wfile.write((json.dumps({"type": kind, "text": value}) + "\n").encode())
                handler.wfile.flush()

            for kind, value in events:
                emit(kind, value)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except (OSError, subprocess.TimeoutExpired) as exc:
            try:
                emit("ended", str(exc))
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                pass


def crash_reports(udid, name, *, max_report_bytes=500_000, max_total_bytes=2_000_000, max_reports=20):
    if not isinstance(name, str) or not name.strip() or len(name) > 200:
        raise ValueError("Enter the app's executable or crash report name first.")
    with tempfile.TemporaryDirectory(prefix="iphone-crashes-") as directory:
        command("idevicecrashreport", "-u", udid, "-k", "-f", name.strip(), directory, timeout=60)
        paths = sorted(Path(directory).rglob("*"), key=lambda path: path.name, reverse=True)
        reports = []
        remaining = max_total_bytes
        for path in paths:
            if not path.is_file() or path.is_symlink() or path.suffix.lower() not in {".ips", ".crash", ".log"}:
                continue
            if remaining <= 0 or len(reports) >= max_reports:
                break
            with path.open("rb") as file:
                content = file.read(min(remaining, max_report_bytes) + 1)
            limit = min(remaining, max_report_bytes)
            reports.append({"name": path.name, "text": content[:limit].decode("utf-8", errors="replace"), "truncated": len(content) > limit})
            remaining -= min(len(content), limit)
        return reports


def handle(handler):
    path = urlsplit(handler.path).path
    if not path.startswith(LOG_PREFIX):
        return False
    if not origin_allowed(handler):
        send_json(handler, 403, {"error": "This origin cannot access device logs."})
        return True
    if handler.command == "OPTIONS":
        handler.send_response(204)
        send_headers(handler, "application/json")
        handler.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        handler.send_header("Access-Control-Allow-Headers", "Content-Type")
        handler.end_headers()
        return True
    try:
        if handler.command == "GET" and path == LOG_PREFIX + "devices":
            send_json(handler, 200, {"devices": devices()})
        elif handler.command == "POST" and path.startswith(LOG_PREFIX + "installed/"):
            if handler.headers.get_content_type() != "application/json":
                raise ValueError("Expected a JSON request.")
            from . import installed_apps
            send_json(handler, 200, installed_apps.handle(path.rsplit("/", 1)[-1], handler._read_json_body()))
        elif handler.command == "POST" and path.startswith(LOG_PREFIX + "captures/"):
            if handler.headers.get_content_type() != "application/json":
                raise ValueError("Expected a JSON request.")
            from . import iphone_log_captures
            send_json(handler, 200, iphone_log_captures.handle(path.rsplit("/", 1)[-1], handler._read_json_body()))
        elif handler.command == "POST" and path in {LOG_PREFIX + "stream", LOG_PREFIX + "crashes", LOG_PREFIX + "processes", LOG_PREFIX + "foreground"}:
            if handler.headers.get_content_type() != "application/json":
                raise ValueError("Expected a JSON request.")
            body = handler._read_json_body()
            udid = validate_device(body)
            if path.endswith("/stream"):
                stream(handler, udid)
            elif path.endswith("/foreground"):
                send_json(handler, 200, {"app": foreground_application(udid)})
            elif path.endswith("/crashes"):
                send_json(handler, 200, {"reports": crash_reports(udid, body.get("name", ""))})
            else:
                send_json(handler, 200, {"text": command("idevicesyslog", "-u", udid, "pidlist")})
        else:
            send_json(handler, 404, {"error": "Not found"})
    except (RuntimeError, ValueError, TypeError, subprocess.TimeoutExpired, OSError) as exc:
        send_json(handler, 400, {"error": str(exc)})
    return True
