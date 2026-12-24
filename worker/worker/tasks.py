import os

import requests

from .binarycache import cache_path, delete_cached_binary, has_cached_binary, load_binary_slice
from .celery_app import celery_app
from .disasm import disassemble_function as run_disassemble_function
from .extract import analyze
from .flutter import text_range
from .dart_decompile import decompile_dart

API_INTERNAL_URL = os.environ.get("API_INTERNAL_URL", "http://api:8000")
INTERNAL_TOKEN = os.environ.get("INTERNAL_TOKEN", "dev-internal-token-change-me")


def _headers() -> dict:
    return {"X-Internal-Token": INTERNAL_TOKEN}


def _report_progress(job_id: str, pct: int, message: str | None = None, phase: str | None = None) -> None:
    try:
        requests.post(
            f"{API_INTERNAL_URL}/internal/jobs/{job_id}/progress",
            json={"progress_pct": pct, "message": message, "phase": phase},
            headers=_headers(),
            timeout=10,
        )
    except Exception:
        pass  # best-effort; final state is still reported via the complete callback


@celery_app.task(name="worker.tasks.analyze_ipa", bind=True)
def analyze_ipa(self, ipa_id: str, job_id: str, storage_path: str) -> bool:
    def progress(pct: int, message: str | None = None, phase: str | None = None) -> None:
        _report_progress(job_id, pct, message, phase)

    try:
        result = analyze(ipa_id, storage_path, progress)
        payload = {
            "success": True,
            "file_tree": result["file_tree"],
            "plists": result["plists"],
            "objc_classes": result["objc_classes"],
            "objc_warnings": result["objc_warnings"],
            "symbols": result["symbols"],
            "binary_stats": result["binary_stats"],
        }
    except Exception as exc:
        payload = {"success": False, "error_message": str(exc)}

    requests.post(
        f"{API_INTERNAL_URL}/internal/jobs/{job_id}/complete",
        json=payload,
        headers=_headers(),
        timeout=60,
    )
    return payload["success"]


@celery_app.task(name="worker.tasks.disassemble_function", bind=True)
def disassemble_function(self, ipa_id: str, job_id: str, address: int) -> bool:
    try:
        binary_id = ipa_id
        flutter_id = f"{ipa_id}.flutter"
        if has_cached_binary(flutter_id):
            framework = load_binary_slice(flutter_id)
            start, end = text_range(framework)
            if start <= address < end:
                binary_id = flutter_id
        binary_data = framework if binary_id == flutter_id else load_binary_slice(ipa_id)
        path = cache_path(binary_id)
        result = run_disassemble_function(path, address, binary_data)
        if binary_id == flutter_id:
            result.update(decompile_dart(path, address))
        payload = {"success": True, "result": result}
    except Exception as exc:
        payload = {"success": False, "error_message": str(exc)}

    requests.post(
        f"{API_INTERNAL_URL}/internal/jobs/{job_id}/disasm_complete",
        json=payload,
        headers=_headers(),
        timeout=60,
    )
    return payload["success"]


@celery_app.task(name="worker.tasks.cleanup_binary")
def cleanup_binary(ipa_id: str) -> bool:
    delete_cached_binary(ipa_id)
    delete_cached_binary(f"{ipa_id}.flutter")
    from .macho_member import cleanup_members
    cleanup_members(ipa_id)
    return True


@celery_app.task(name="worker.tasks.analyze_macho_member")
def analyze_macho_member(ipa_id: str, job_id: str, storage_path: str, member: str, image: dict, address: int | None):
    from .macho_member import analyze_member

    try:
        payload = {"result": analyze_member(ipa_id, storage_path, member, image, address)}
    except Exception as exc:
        payload = {"error": str(exc) or "Mach-O analysis failed"}
    response = requests.post(
        f"{API_INTERNAL_URL}/internal/macho-analysis/{job_id}/complete",
        json=payload, headers=_headers(), timeout=60,
    )
    response.raise_for_status()


@celery_app.task(name="worker.tasks.android_flutter")
def android_flutter(job_id: str, storage_path: str, member: str, address: int | None):
    from .android_flutter import analyze_library

    try:
        payload = {"result": analyze_library(storage_path, member, address)}
    except Exception as exc:
        payload = {"error": str(exc) or "Unsupported Flutter library"}
    response = requests.post(
        f"{API_INTERNAL_URL}/internal/android-jobs/{job_id}/flutter",
        json=payload, headers=_headers(), timeout=60,
    )
    response.raise_for_status()


@celery_app.task(name="worker.tasks.flutter_strings")
def flutter_strings(job_id: str, storage_path: str, member: str, platform: str,
                    slice_offset: int, slice_size: int | None):
    from .flutter_strings import analyze_strings

    try:
        payload = {"result": analyze_strings(storage_path, member, slice_offset, slice_size)}
    except Exception as exc:
        payload = {"error": str(exc) or "DART_STRINGS_UNAVAILABLE"}
    endpoint = (f"/internal/android-jobs/{job_id}/flutter" if platform == "android"
                else f"/internal/macho-analysis/{job_id}/complete")
    response = requests.post(f"{API_INTERNAL_URL}{endpoint}", json=payload, headers=_headers(), timeout=60)
    response.raise_for_status()
