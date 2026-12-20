"""Create and read saved WebDeOb captures."""

import json
import re
from collections import Counter
from datetime import datetime, timezone
from threading import Lock
from typing import Annotated, Literal
from urllib.parse import unquote, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field, JsonValue, ValidationError
from sqlalchemy.orm import Session

from ..db import get_db
from ..web_models import WebCapture
from ..web_browser_sources import BrowserSnapshot, MAX_WIRE_BYTES, file_bytes, merge_snapshot, sources_zip
from ..web_capture import CaptureError, capture, capture_observed_sources, normalize_url, validate_capture_target
from ..web_endpoints import destination_server, find_endpoints
from ..web_environment import environment_findings

capture_lock = Lock()


def require_dashboard_origin(request: Request):
    origin = request.headers.get("origin")
    if origin and urlsplit(origin).netloc.lower() != request.headers.get("host", "").lower():
        raise HTTPException(403, "Open this feature from the dashboard's own origin.")


router = APIRouter(prefix="/api/webdeob/captures", dependencies=[Depends(require_dashboard_origin)])


class CaptureRequest(BaseModel):
    url: str = Field(max_length=4096)
    browser_only: bool = False


def _summary(row):
    return {"id": row.id, "url": row.url, "created_at": row.created_at.isoformat() + "Z",
            "file_count": row.file_count}


@router.get("")
def list_captures(db: Session = Depends(get_db)):
    rows = db.query(WebCapture.id, WebCapture.url, WebCapture.created_at, WebCapture.file_count)
    return [_summary(row) for row in rows.order_by(WebCapture.created_at.desc())]


@router.get("/report-index")
def list_report_captures(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    rows = db.query(WebCapture.id, WebCapture.url, WebCapture.created_at, WebCapture.file_count)
    page = rows.order_by(WebCapture.created_at.desc(), WebCapture.id).offset(offset).limit(limit + 1).all()
    return {
        "captures": [{**_summary(row), "url": _report_url(row.url)} for row in page[:limit]],
        "next_offset": offset + limit if len(page) > limit else None,
    }


@router.post("", status_code=201)
def create_capture(body: CaptureRequest, db: Session = Depends(get_db)):
    if not capture_lock.acquire(blocking=False):
        raise HTTPException(429, "A web capture is already running.")
    try:
        url = normalize_url(body.url.strip())
        if body.browser_only:
            validate_capture_target(url)
            files, notes = [], []
        else:
            files, notes = capture(url)
            if not files:
                raise CaptureError("No static pages were captured.")
        row = WebCapture(url=url, file_count=len(files), files_json=json.dumps(files), notes_json=json.dumps(notes))
        db.add(row)
        db.commit()
        return _summary(row)
    except CaptureError as exc:
        raise HTTPException(400, str(exc)) from exc
    finally:
        capture_lock.release()


def _get_capture(capture_id: str, db: Session):
    row = db.get(WebCapture, capture_id)
    if row is None:
        raise HTTPException(404, "Capture not found.")
    return row


@router.get("/{capture_id}")
def get_capture(capture_id: str, db: Session = Depends(get_db)):
    row = _get_capture(capture_id, db)
    saved_files = json.loads(row.files_json)
    files = [
        {"id": index, **{key: value for key, value in file.items() if key not in {"source", "data_base64", "environment_findings"}}}
        for index, file in enumerate(saved_files)
    ]
    endpoints, truncated = find_endpoints(saved_files)
    settings, settings_truncated = environment_findings(saved_files)
    return {**_summary(row), "files": files, "notes": json.loads(row.notes_json),
            "endpoints": endpoints, "endpoints_truncated": truncated,
            "environment": settings, "environment_truncated": settings_truncated}


class ObservedSource(BaseModel):
    url: str = Field(max_length=4096)
    kind: Literal["script", "style"]


@router.post("/{capture_id}/observed-sources")
def save_observed_sources(
    capture_id: str,
    resources: Annotated[list[ObservedSource], Field(max_length=120)],
    db: Session = Depends(get_db),
):
    if not capture_lock.acquire(blocking=False):
        raise HTTPException(429, "A web capture is already running.")
    try:
        row = _get_capture(capture_id, db)
        saved = json.loads(row.files_json)
        # A second call may retry misses, but cannot grow a capture indefinitely.
        if len(saved) >= 60:
            return _summary(row)
        notes = json.loads(row.notes_json)
        files, new_notes = capture_observed_sources(
            row.url, [(item.kind, item.url) for item in resources], saved,
        )
        available_slots = 60 - len(saved)
        saved.extend(files[:available_slots])
        if len(files) > available_slots:
            new_notes.append("Capture stopped at its saved-file limit.")
        if files or new_notes:
            row.files_json = json.dumps(saved)
            row.file_count = len(saved)
            row.notes_json = json.dumps(list(dict.fromkeys([*notes, *new_notes]))[:100])
            db.commit()
        return _summary(row)
    finally:
        capture_lock.release()


@router.post("/{capture_id}/browser-sources")
async def save_browser_sources(capture_id: str, request: Request, db: Session = Depends(get_db)):
    payload = bytearray()
    async for chunk in request.stream():
        if len(payload) + len(chunk) > MAX_WIRE_BYTES:
            raise HTTPException(413, "Browser Sources payload is too large.")
        payload.extend(chunk)
    try:
        snapshot = BrowserSnapshot.model_validate_json(payload)
    except ValidationError as exc:
        raise HTTPException(422, "The recorder returned an invalid Browser Sources snapshot.") from exc
    if not capture_lock.acquire(blocking=False):
        raise HTTPException(429, "A web capture is already running.")
    try:
        row = _get_capture(capture_id, db)
        saved = json.loads(row.files_json)
        notes = await run_in_threadpool(merge_snapshot, row.url, saved, snapshot)
        row.files_json = json.dumps(saved)
        row.file_count = len(saved)
        row.notes_json = json.dumps(list(dict.fromkeys([*json.loads(row.notes_json), *notes]))[:100])
        db.commit()
        return _summary(row)
    finally:
        capture_lock.release()


def _saved_file(capture_id: str, file_id: int, db: Session):
    files = json.loads(_get_capture(capture_id, db).files_json)
    if not 0 <= file_id < len(files):
        raise HTTPException(404, "File not found.")
    return files[file_id]


@router.get("/{capture_id}/files/{file_id}")
def get_file(capture_id: str, file_id: int, db: Session = Depends(get_db)):
    file = _saved_file(capture_id, file_id, db)
    return {"source": file.get("source"), "content_type": file["content_type"], "size": file["size"]}


@router.get("/{capture_id}/files/{file_id}/download")
def download_file(capture_id: str, file_id: int, db: Session = Depends(get_db)):
    file = _saved_file(capture_id, file_id, db)
    path = file.get("name") or urlsplit(file["url"]).path
    name = re.sub(r"[^A-Za-z0-9._-]", "_", path.rsplit("/", 1)[-1])[:120].strip(".") or "source.html"
    return Response(file_bytes(file), media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{name}"', "X-Content-Type-Options": "nosniff",
    })


@router.get("/{capture_id}/sources.zip")
def download_sources(capture_id: str, db: Session = Depends(get_db)):
    row = _get_capture(capture_id, db)
    return Response(sources_zip(json.loads(row.files_json)), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="webdeob-{row.id}-sources.zip"',
        "X-Content-Type-Options": "nosniff",
    })


_MEDIA_TYPES = {
    "application/json", "application/problem+json", "application/graphql+json",
    "application/x-www-form-urlencoded", "multipart/form-data", "application/octet-stream",
    "text/plain", "text/html", "text/event-stream", "application/xml", "text/xml",
}
_SECRET_SEGMENT = re.compile(r"(?:access[-_]?token|refresh[-_]?token|password|credentials?|api[-_]?key|secret|session[-_]?id|token)", re.I)
_UUID_SEGMENT = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", re.I)


def _public_path(path: str) -> str:
    parts = []
    previous = ""
    for original in path.split("/"):
        segment = unquote(original)
        sensitive = (
            _SECRET_SEGMENT.fullmatch(previous) or _UUID_SEGMENT.fullmatch(segment)
            or (segment.startswith("eyJ") and segment.count(".") == 2)
            or (re.fullmatch(r"[A-Za-z0-9_+=.%~-]{24,}", segment) and re.search(r"[0-9]", segment))
        )
        parts.append("[masked]" if segment and sensitive else original)
        previous = segment
    return "/".join(parts)


def _masked_headers(headers: dict) -> dict:
    output = {}
    for key, value in headers.items():
        name = key.lower()
        essence = value.split(";", 1)[0].strip().lower() if value is not None else ""
        safe = ((name == "content-type" and essence in _MEDIA_TYPES)
                or (name == "content-length" and re.fullmatch(r"[0-9]{1,12}", essence)))
        output[name] = essence if safe else None
    return output


HeaderName = Annotated[str, Field(pattern=r"^[A-Za-z0-9-]{1,64}$")]
HeaderValue = Annotated[str, Field(max_length=1024)]
ByteCount = Annotated[int, Field(ge=0, le=2**53 - 1)]


_SECRET_JSON_KEY = re.compile(
    r"password|passwd|passphrase|credential|token|cookie|secret|authorization|api[-_]?key|private[-_]?key|session[-_]?id",
    re.I,
)


def _masked_json(value: JsonValue) -> JsonValue:
    remaining = 100

    def mask(item, depth=0):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 6:
            return "[truncated]"
        if item is None or isinstance(item, bool):
            return item
        if isinstance(item, list):
            return [mask(child, depth + 1) for child in item[:24]]
        if isinstance(item, dict):
            result = {}
            for index, (key, child) in enumerate(item.items()):
                if index >= 24:
                    break
                safe = re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,39}", key) and not re.search(r"[0-9]{5,}", key)
                result[key if safe else f"[masked key {index + 1}]"] = (
                    mask(child, depth + 1) if safe and not _SECRET_JSON_KEY.search(key) else "[masked]"
                )
            return result
        return "[truncated]" if item == "[truncated]" else "[masked]"

    return mask(value)


class RuntimeJsonPreview(BaseModel):
    value: JsonValue


class RuntimeDetails(BaseModel):
    request_headers: dict[HeaderName, HeaderValue | None] = Field(default_factory=dict, max_length=64)
    response_headers: dict[HeaderName, HeaderValue | None] = Field(default_factory=dict, max_length=64)
    query_parameters: int | None = Field(None, ge=0, le=1000)
    has_request_body: bool | None = None
    request_body_bytes: ByteCount | None = None
    response_body_bytes: ByteCount | None = None
    transferred_bytes: ByteCount | None = None
    request_json: RuntimeJsonPreview | None = None
    response_json: RuntimeJsonPreview | None = None


def _recording_url(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        url = urlsplit(value)
        if url.scheme not in {"http", "https"} or not url.hostname:
            raise ValueError
        # Strip credentials, query strings, and fragments even for direct API clients.
        return url._replace(netloc=url.netloc.rsplit("@", 1)[-1], path=_public_path(url.path), query="", fragment="").geturl()
    except ValueError as exc:
        raise HTTPException(400, "Recording URLs must use HTTP or HTTPS.") from exc


class RuntimeRequest(BaseModel):
    url: str = Field(max_length=8192)
    method: str = Field(pattern=r"^[A-Z-]{1,24}$")
    status: int | None = Field(None, ge=100, le=599)
    type: Literal["fetch", "xhr", "eventsource", "ping", "preflight", "script"]
    page: str | None = Field(None, max_length=8192)
    script: str | None = Field(None, max_length=8192)
    line: int | None = Field(None, ge=1, le=10_000_000)
    details: RuntimeDetails | None = None


class RuntimeRecording(BaseModel):
    requests: list[RuntimeRequest] = Field(max_length=1000)
    truncated: bool = False


@router.get("/{capture_id}/runtime")
def get_runtime(capture_id: str, db: Session = Depends(get_db)):
    row = _get_capture(capture_id, db)
    if not row.runtime_json:
        return None
    payload = json.loads(row.runtime_json)
    for entry in payload["requests"]:
        for field in ("url", "page", "script"):
            entry[field] = _recording_url(entry[field])
        entry["destination"] = destination_server(entry["url"])
    return payload


@router.put("/{capture_id}/runtime")
def save_runtime(capture_id: str, recording: RuntimeRecording, db: Session = Depends(get_db)):
    row = _get_capture(capture_id, db)
    payload = recording.model_dump()
    previews = 0
    for entry in payload["requests"]:
        for field in ("url", "page", "script"):
            entry[field] = _recording_url(entry[field])
        if details := entry["details"]:
            for field in ("request_headers", "response_headers"):
                details[field] = _masked_headers(details[field])
            for field in ("request_json", "response_json"):
                if preview := details[field]:
                    details[field] = {"value": _masked_json(preview["value"])} if previews < 60 else None
                    previews += 1
    payload["saved_at"] = datetime.now(timezone.utc).isoformat()
    row.runtime_json = json.dumps(payload)
    db.commit()
    return get_runtime(capture_id, db)


def _report_url(value: str | None) -> str | None:
    try:
        return _recording_url(value)
    except HTTPException:
        return None


def _report_reference(value: str) -> str:
    # Static references are not always complete URLs. Drop query and fragment
    # values from the report while preserving relative routes and placeholders.
    try:
        url = urlsplit(value)
        return url._replace(netloc=url.netloc.rsplit("@", 1)[-1],
                            path=_public_path(url.path), query="", fragment="").geturl()
    except ValueError:
        return "[unresolved reference]"


@router.get("/{capture_id}/report")
def capture_report(
    capture_id: str,
    section: Literal["overview", "static", "runtime", "environment"] = "overview",
    limit: int = Query(30, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    row = _get_capture(capture_id, db)
    report = {"capture": {**_summary(row), "url": _report_url(row.url)}, "section": section}
    if section == "runtime":
        runtime = get_runtime(capture_id, db)
        items = [
            {field: request.get(field) for field in ("url", "destination", "method", "status",
                                                      "type", "page", "script", "line")}
            for request in (runtime or {}).get("requests", [])
        ]
        report.update(recording_saved_at=(runtime or {}).get("saved_at"),
                      source_truncated=bool((runtime or {}).get("truncated")))
    else:
        detail = get_capture(capture_id, db)

        def evidence(entry):
            return {"file": _report_url(detail["files"][entry["file_id"]]["url"]), "line": entry["line"]}

        if section == "static":
            items = [{"endpoint": _report_reference(entry["endpoint"]), "destination": entry["destination"],
                      "method": entry["method"], "evidence": entry["evidence"], **evidence(entry)}
                     for entry in detail["endpoints"]]
            report["source_truncated"] = detail["endpoints_truncated"]
        elif section == "environment":
            items = [{"setting": entry["name"], "potential_credential": entry["secret"], **evidence(entry)}
                     for entry in detail["environment"]]
            report["source_truncated"] = detail["environment_truncated"]
        else:
            runtime = get_runtime(capture_id, db)
            requests = (runtime or {}).get("requests", [])
            static_hosts = Counter(entry["destination"] for entry in detail["endpoints"] if entry["destination"])
            runtime_hosts = Counter(entry["destination"] for entry in requests if entry["destination"])
            return {
                **report,
                "potential_credentials": sum(entry["secret"] for entry in detail["environment"]),
                "environment_findings": len(detail["environment"]),
                "static_references": len(detail["endpoints"]),
                "runtime_recorded": runtime is not None,
                "runtime_requests": len(requests),
                "destinations": {
                    "static": dict(static_hosts.most_common(20)),
                    "runtime": dict(runtime_hosts.most_common(20)),
                },
                "capture_notes_count": len(detail["notes"]),
                "truncated": {
                    "static": detail["endpoints_truncated"],
                    "runtime": bool((runtime or {}).get("truncated")),
                    "environment": detail["environment_truncated"],
                },
            }
    return {**report, "total": len(items), "items": items[offset:offset + limit],
            "next_offset": offset + limit if offset + limit < len(items) else None}
