"""Normalize Apple JSON IPS and translated crash reports for static symbolication."""

import json
import re
import uuid
from datetime import datetime, timezone

MAX_REPORT_BYTES = 8 * 1024 * 1024


def number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 16 if value.lower().startswith("0x") else 10)
        except ValueError:
            return None
    return None


def normal_uuid(value):
    try:
        return str(uuid.UUID(str(value))).upper() if value else None
    except (ValueError, AttributeError):
        return None


def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        normalized = re.sub(r"\s+([+-]\d{2}:?\d{2})$", r"\1", value.strip().replace("Z", "+00:00"))
        parsed = datetime.fromisoformat(normalized)
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except ValueError:
        return None


def register_value(state, name):
    value = state.get(name)
    if isinstance(value, dict):
        value = value.get("value")
    return number(value)


def _json_objects(text):
    decoder = json.JSONDecoder()
    source = text.lstrip("\ufeff\n\r\t ")
    first, offset = decoder.raw_decode(source)
    if not isinstance(first, dict):
        raise ValueError("Crash report must contain JSON objects")
    tail = source[offset:].strip()
    if not tail:
        return {}, first
    second, end = decoder.raw_decode(tail)
    if not isinstance(second, dict) or tail[end:].strip():
        raise ValueError("Unexpected additional crash report data")
    return first, second


def _image(index, image):
    base, size = number(image.get("base")), number(image.get("size"))
    return {"image_index": index, "uuid": normal_uuid(image.get("uuid")), "architecture": image.get("arch"),
            "base": base, "size": size, "name": image.get("name"), "path": image.get("path"), "source": image.get("source")}


def _frame(frame, images, index):
    image_index, offset = number(frame.get("imageIndex")), number(frame.get("imageOffset"))
    image = images[image_index] if image_index is not None and 0 <= image_index < len(images) else None
    base = image["base"] if image else None
    return {"frame_index": index, "kind": "frame", "image": image, "image_offset": offset,
            "runtime_address": base + offset if base is not None and offset is not None else None,
            "reported_symbol": frame.get("symbol"), "reported_symbol_offset": number(frame.get("symbolLocation"))}


def _register_frame(name, address, images):
    if address is None:
        return None
    containing = [image for image in images if image["base"] is not None and image["size"] is not None and image["size"] > 0
                  and image["base"] <= address < image["base"] + image["size"]]
    # Prefer a unique process image over overlapping shared-cache entries.
    process_images = [image for image in containing if image.get("source") == "P"]
    if len(process_images) == 1:
        containing = process_images
    image = containing[0] if len(containing) == 1 else None
    return {"frame_index": None, "kind": name, "image": image, "image_offset": address - image["base"] if image else None,
            "runtime_address": address, "reported_symbol": None, "reported_symbol_offset": None}


def _ips(text, max_frames):
    header, body = _json_objects(text)
    if not isinstance(body.get("threads"), list) and not isinstance(body.get("usedImages"), list):
        raise ValueError("This IPS does not contain a crash backtrace or binary images (it may be a diagnostic or jetsam report)")
    images = [_image(index, item if isinstance(item, dict) else {}) for index, item in enumerate(body.get("usedImages") or [])]
    threads = body.get("threads") or []
    fault = number(body.get("faultingThread"))
    warnings = []
    if fault is None or not 0 <= fault < len(threads):
        triggered = [index for index, thread in enumerate(threads) if isinstance(thread, dict) and thread.get("triggered") is True]
        fault = triggered[0] if len(triggered) == 1 else None
    thread = threads[fault] if fault is not None and isinstance(threads[fault], dict) else {}
    if fault is None:
        warnings.append("The report does not identify a unique faulting thread.")
    state = thread.get("threadState") or {}
    if not isinstance(state, dict):
        state = {}
    registers = {name: register_value(state, name) for name in ("pc", "lr", "sp", "fp", "far", "esr", "rip", "rsp", "rbp") if name in state}
    esr = state.get("esr")
    pc_obj = state.get("pc")
    pc = registers.get("pc") if registers.get("pc") is not None else registers.get("rip")
    frames = [_frame(frame if isinstance(frame, dict) else {}, images, index) for index, frame in enumerate((thread.get("frames") or [])[:max_frames])]
    last_exception = []
    for index, frame in enumerate((body.get("lastExceptionBacktrace") or [])[:min(10, max_frames)]):
        parsed = _frame(frame if isinstance(frame, dict) else {}, images, index)
        parsed["kind"] = "last_exception"
        last_exception.append(parsed)
    pc_frame = _register_frame("pc", pc, images)
    lr_frame = _register_frame("lr", registers.get("lr"), images)
    if pc_frame and not pc_frame["image"]:
        warnings.append("The reported program counter is outside uniquely mapped binary images; stack frames may provide context.")
    if pc_frame and frames and pc_frame["runtime_address"] != frames[0]["runtime_address"]:
        warnings.append("The program counter and first backtrace frame have different addresses; preserve both as separate evidence.")
    bundle_info = body.get("bundleInfo") or {}
    if not isinstance(bundle_info, dict):
        bundle_info = {}
    body_bundle = bundle_info.get("CFBundleIdentifier") or body.get("bundleID")
    if header.get("bundleID") and body_bundle and str(header["bundleID"]).casefold() != str(body_bundle).casefold():
        raise ValueError("IPS metadata and crash body report different bundle identifiers")
    exception = body.get("exception") if isinstance(body.get("exception"), dict) else {}
    termination = body.get("termination") if isinstance(body.get("termination"), dict) else {}
    return {"format": "ips", "incident_id": body.get("incident") or header.get("incident_id"),
            "bundle_id": body_bundle or header.get("bundleID"), "process": body.get("procName") or header.get("name"),
            "pid": number(body.get("pid")), "timestamp": body.get("captureTime") or header.get("timestamp"),
            "os_version": body.get("osVersion"), "exception": exception, "termination": termination,
            "application_specific_information": body.get("asi"), "faulting_thread": fault, "thread_queue": thread.get("queue"),
            "registers": registers, "esr_description": esr.get("description") if isinstance(esr, dict) else None,
            "pc_matches_crash_frame": pc_obj.get("matchesCrashFrame") if isinstance(pc_obj, dict) else None,
            "pc_frame": pc_frame, "lr_frame": lr_frame, "frames": frames, "last_exception_frames": last_exception, "warnings": warnings}


def _legacy(text, max_frames):
    def field(name):
        match = re.search(r"^" + re.escape(name) + r":\s*(.*?)\s*$", text, re.M)
        return match.group(1) if match else None

    image_section = re.split(r"^Binary Images:\s*$", text, flags=re.M)
    images = []
    if len(image_section) > 1:
        for line in image_section[1].splitlines():
            match = re.match(r"\s*(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\s+(.+?)\s+<([0-9a-fA-F-]+)>\s*(.*)", line)
            if not match:
                continue
            base, end = int(match[1], 16), int(match[2], 16)
            words = match[3].split()
            arch = next((word for word in words if word.lower() in ("arm64", "arm64e", "arm64e.x1", "x86_64", "x86_64h", "armv7")), None)
            path = match[5]
            name = path.rsplit("/", 1)[-1] if path else words[0].lstrip("+")
            images.append(_image(len(images), {"base": base, "size": end - base + 1, "uuid": match[4], "arch": arch, "name": name, "path": path}))
    thread_match = re.search(r"^Thread\s+(\d+)\s+Crashed(?:[^\n]*):\s*\n(.*?)(?=^\s*$|^Thread\s+\d+|\Z)", text, re.M | re.S)
    fault = int(thread_match[1]) if thread_match else number(field("Triggered by Thread") or field("Crashed Thread"))
    if not thread_match and fault is not None:
        thread_match = re.search(r"^Thread\s+" + str(fault) + r"(?: [^\n]*)?:\s*\n(.*?)(?=^\s*$|^Thread\s+\d+|\Z)", text, re.M | re.S)
    frames = []
    if thread_match:
        for line in thread_match.group(thread_match.lastindex).splitlines():
            match = re.match(r"\s*(\d+)\s+(.+?)\s+(0x[0-9a-fA-F]+)\s*(.*)", line)
            if not match:
                continue
            address = int(match[3], 16)
            frame = _register_frame("frame", address, images)
            frame["frame_index"] = int(match[1])
            frame["reported_symbol"] = match[4] if match[4] and not match[4].startswith("0x") else None
            frames.append(frame)
            if len(frames) >= max_frames:
                break
    # Read only the faulting thread's state section, where available.
    registers = {}
    esr_description = None
    if fault is not None:
        state = re.search(r"^Thread\s+" + str(fault) + r"\s+crashed with[^\n]*Thread State[^\n]*:\s*\n(.*?)(?=^\s*$|^Binary Images:|\Z)", text, re.M | re.S | re.I)
        if state:
            registers = {key.lower(): int(value, 16) for key, value in re.findall(r"\b(pc|lr|sp|fp|far|esr|rip|rsp|rbp):\s*(0x[0-9a-fA-F]+)", state[1], re.I)}
            esr = re.search(r"\besr:\s*0x[0-9a-fA-F]+\s+([^\n]+)", state[1])
            esr_description = esr[1].strip() if esr else None
    process = field("Process") or ""
    pid = re.search(r"\[(\d+)\]$", process)
    exception_type = field("Exception Type")
    if not images and not exception_type:
        raise ValueError("Input is not a recognized iOS crash report")
    return {"format": "crash", "incident_id": field("Incident Identifier"), "bundle_id": field("Identifier"),
            "process": process.split(" [", 1)[0] or None, "pid": int(pid[1]) if pid else None, "timestamp": field("Date/Time"),
            "os_version": field("OS Version"), "exception": {"type": exception_type, "subtype": field("Exception Subtype"), "codes": field("Exception Codes")},
            "termination": {"reason": field("Termination Reason")}, "application_specific_information": None,
            "faulting_thread": fault, "thread_queue": None, "registers": registers, "esr_description": esr_description,
            "pc_matches_crash_frame": None, "pc_frame": _register_frame("pc", registers.get("pc", registers.get("rip")), images),
            "lr_frame": _register_frame("lr", registers.get("lr"), images), "frames": frames, "last_exception_frames": [],
            "warnings": [] if fault is not None else ["The translated report does not identify a faulting thread."]}


def parse_report(text, max_frames=12):
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ValueError("Crash report exceeds the 8 MiB inspection limit")
    if text.lstrip("\ufeff\n\r\t ").startswith("{"):
        return _ips(text, max_frames)
    return _legacy(text, max_frames)
