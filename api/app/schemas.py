from datetime import datetime
from typing import Optional, Any

from pydantic import BaseModel


class IPAOut(BaseModel):
    platform: str = "ios"
    protection: Optional[dict] = None
    id: str
    original_filename: str
    sha256: Optional[str] = None
    size_bytes: int
    app_name: Optional[str] = None
    bundle_id: Optional[str] = None
    version_name: Optional[str] = None
    build_number: Optional[str] = None
    status: str
    error_message: Optional[str] = None
    uploaded_at: datetime

    class Config:
        from_attributes = True


class FileTreeNodeOut(BaseModel):
    path: str
    name: str
    kind: str
    size_bytes: Optional[int] = None
    mime_guess: Optional[str] = None
    is_main_binary: bool = False
    children: list["FileTreeNodeOut"] = []


class PlistOut(BaseModel):
    kind: str
    node_path: str
    parsed: Any


class MethodOut(BaseModel):
    selector: str
    type_encoding: Optional[str] = None
    address: Optional[int] = None
    size: Optional[int] = None


class PropertyOut(BaseModel):
    name: str
    attributes: Optional[str] = None


class IvarOut(BaseModel):
    name: str
    type_encoding: Optional[str] = None
    offset: Optional[int] = None


class ObjCClassOut(BaseModel):
    name: str
    superclass: Optional[str] = None
    superclass_resolved: bool = False
    instance_methods: list[MethodOut] = []
    class_methods: list[MethodOut] = []
    properties: list[PropertyOut] = []
    protocols: list[str] = []
    ivars: list[IvarOut] = []


class ObjCClassesResponse(BaseModel):
    classes: list[ObjCClassOut]
    warnings: list[str] = []


class FilePreviewOut(BaseModel):
    path: str
    size_bytes: int
    kind: str
    mime_guess: Optional[str] = None
    text: Optional[str] = None
    parsed: Optional[Any] = None
    image_base64: Optional[str] = None
    hex_preview: Optional[str] = None
    truncated: bool = False

    class Config:
        from_attributes = True


class FunctionOut(BaseModel):
    aliases: list[str] = []
    address: int
    size: Optional[int] = None  # bytes of code, up to the next function start
    name: str
    source: str  # "objc_method" | "symbol" | "flutter"
    class_name: Optional[str] = None
    is_class_method: Optional[bool] = None


class DisasmOpOut(BaseModel):
    address: Optional[int] = None
    bytes: Optional[str] = None
    disasm: Optional[str] = None
    type: Optional[str] = None


class CallOut(BaseModel):
    address: int
    target: int
    target_name: Optional[str] = None


class CallerOut(BaseModel):
    address: int
    caller_name: Optional[str] = None


class DisasmOut(BaseModel):
    address: int
    name: Optional[str] = None
    size: Optional[int] = None
    signature: Optional[str] = None
    ops: list[DisasmOpOut] = []
    calls_out: list[CallOut] = []
    callers_in: list[CallerOut] = []
    decompiled_code: Optional[str] = None
    decompile_error: Optional[str] = None
    dart_code: Optional[str] = None
    dart_error: Optional[str] = None


class DisasmRequestResult(BaseModel):
    cached: bool
    result: Optional[DisasmOut] = None
    job_id: Optional[str] = None


class CompareScanRef(BaseModel):
    id: str
    filename: str


class FileEntryOut(BaseModel):
    path: str
    kind: str
    size_bytes: Optional[int] = None


class FileChangedOut(BaseModel):
    path: str
    size_a: Optional[int] = None
    size_b: Optional[int] = None


class FileDiffOut(BaseModel):
    only_in_a: list[FileEntryOut] = []
    only_in_a_total: int = 0
    only_in_b: list[FileEntryOut] = []
    only_in_b_total: int = 0
    changed: list[FileChangedOut] = []
    changed_total: int = 0
    common_total: int = 0


class ClassSummaryOut(BaseModel):
    name: str
    superclass: Optional[str] = None
    instance_method_count: int = 0
    class_method_count: int = 0
    property_count: int = 0


class ClassChangedOut(BaseModel):
    name: str
    a: ClassSummaryOut
    b: ClassSummaryOut


class ClassDiffOut(BaseModel):
    only_in_a: list[ClassSummaryOut] = []
    only_in_a_total: int = 0
    only_in_b: list[ClassSummaryOut] = []
    only_in_b_total: int = 0
    changed: list[ClassChangedOut] = []
    changed_total: int = 0
    common_total: int = 0


class FunctionChangedOut(BaseModel):
    name: str
    size_a: int
    size_b: int


class FunctionDiffOut(BaseModel):
    only_in_a: list[str] = []
    only_in_a_total: int = 0
    only_in_b: list[str] = []
    only_in_b_total: int = 0
    changed: list[FunctionChangedOut] = []  # same name, different code size; biggest difference first
    changed_total: int = 0
    larger_in_a_total: int = 0
    larger_in_b_total: int = 0
    common_total: int = 0


class BinaryStatsOut(BaseModel):
    path: Optional[str] = None
    file_size: Optional[int] = None
    text_size: Optional[int] = None  # __TEXT,__text
    size_source: Optional[str] = None  # "function_starts" | "named_symbols" (sizes are upper bounds)
    function_count: Optional[int] = None  # every function, named or not
    unnamed_function_count: Optional[int] = None
    named_function_count: int = 0
    named_code_size: int = 0  # bytes of code inside named functions


class BinaryRegionOut(BaseModel):
    name: str  # "__TEXT" or "__TEXT,__text"
    kind: str  # "segment" | "section"
    size_a: Optional[int] = None
    size_b: Optional[int] = None


class BinaryDiffOut(BaseModel):
    a: Optional[BinaryStatsOut] = None  # None: scan predates code-size analysis, needs a re-analyse
    b: Optional[BinaryStatsOut] = None
    regions: list[BinaryRegionOut] = []


class CompareResponse(BaseModel):
    a: CompareScanRef
    b: CompareScanRef
    binary: BinaryDiffOut
    files: FileDiffOut
    classes: ClassDiffOut
    functions: FunctionDiffOut
    job_id: Optional[str] = None


class JobOut(BaseModel):
    id: str
    ipa_id: str
    phase: str
    status: str
    progress_pct: int
    message: Optional[str] = None
    error_message: Optional[str] = None
    context_address: Optional[int] = None
    stop_requested: bool = False

    class Config:
        from_attributes = True


class StartDynamicRequest(BaseModel):
    bundle_id: Optional[str] = None
    classes: list[str] = []
    trace_network: bool = True
    trace_crypto: bool = True
    duration_secs: int = 30
    custom_script: Optional[str] = None
    device_id: Optional[str] = None


class CodeshareResolveRequest(BaseModel):
    input: str


class CodeshareResolveResponse(BaseModel):
    author: str
    slug: str
    project_name: str
    source: str
    fingerprint: str
    url: str


class DynamicRunConfigOut(BaseModel):
    bundle_id: Optional[str] = None
    classes: list[str] = []
    trace_network: bool = True
    trace_crypto: bool = True
    duration_secs: int = 30
    has_custom_script: bool = False
    device_id: Optional[str] = None


class DynamicRunOut(BaseModel):
    id: str
    ipa_id: str
    status: str
    progress_pct: int
    message: Optional[str] = None
    error_message: Optional[str] = None
    stop_requested: bool = False
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    config: Optional[DynamicRunConfigOut] = None

    class Config:
        from_attributes = True


class DynamicTraceOut(BaseModel):
    seq: int
    ts_offset_ms: int
    category: str
    summary: str
    detail: Any

    class Config:
        from_attributes = True


class DynamicEventIn(BaseModel):
    ts_offset_ms: int
    category: str
    summary: str
    detail: Any = None


class DynamicEventsBatchIn(BaseModel):
    events: list[DynamicEventIn]


class DynamicCompletePayload(BaseModel):
    success: bool
    error_message: Optional[str] = None


# ---------------------------------------------------------------------------
# Android (APK)
# ---------------------------------------------------------------------------


class APKOut(BaseModel):
    platform: str = "android"
    protection: Optional[dict] = None
    id: str
    original_filename: str
    sha256: Optional[str] = None
    size_bytes: int
    status: str
    error_message: Optional[str] = None
    app_name: Optional[str] = None
    package_name: Optional[str] = None
    version_name: Optional[str] = None
    version_code: Optional[str] = None
    min_sdk_version: Optional[str] = None
    target_sdk_version: Optional[str] = None
    security_manifest_available: bool = False
    signature_checked: bool = False
    signature_verified: Optional[bool] = None
    is_split: Optional[bool] = None
    split_name: Optional[str] = None
    split_types: list[str] = []
    signer_cert_sha256: Optional[str] = None
    signer_cert_sha256s: list[str] = []
    uses_cleartext: Optional[bool] = None
    allow_backup: Optional[bool] = None
    debuggable: Optional[bool] = None
    network_security_config: Optional[str] = None
    full_backup_content: Optional[str] = None
    data_extraction_rules: Optional[str] = None
    uploaded_at: datetime

    class Config:
        from_attributes = True


class ApkFileTreeNodeOut(BaseModel):
    path: str
    name: str
    kind: str
    size_bytes: Optional[int] = None
    mime_guess: Optional[str] = None
    is_main_binary: bool = False
    children: list["ApkFileTreeNodeOut"] = []


class ManifestOut(BaseModel):
    parsed: Any
    warnings: list[str] = []


class DexMethodOut(BaseModel):
    name: str
    descriptor: Optional[str] = None
    access_flags: Optional[str] = None


class DexFieldOut(BaseModel):
    name: str
    descriptor: Optional[str] = None
    access_flags: Optional[str] = None


class DexClassOut(BaseModel):
    name: str
    superclass: Optional[str] = None
    access_flags: Optional[str] = None
    interfaces: list[str] = []
    methods: list[DexMethodOut] = []
    fields: list[DexFieldOut] = []


class DexClassesResponse(BaseModel):
    classes: list[DexClassOut]
    warnings: list[str] = []
    # Set when the caller searched/paginated via the classes endpoint. Omitted
    # (None) for the unfiltered "give me everything" call the web UI makes.
    total_matches: Optional[int] = None
    returned_count: Optional[int] = None
    truncated: bool = False


class ClassSourceOut(BaseModel):
    class_name: str
    java_code: Optional[str] = None
    java_error: Optional[str] = None
    smali_code: Optional[str] = None
    smali_error: Optional[str] = None
    truncated: bool = False


class ClassSourceRequestResult(BaseModel):
    cached: bool
    result: Optional[ClassSourceOut] = None
    job_id: Optional[str] = None


class AndroidJobOut(BaseModel):
    id: str
    apk_id: str
    phase: str
    status: str
    progress_pct: int
    message: Optional[str] = None
    error_message: Optional[str] = None
    context_class_name: Optional[str] = None

    class Config:
        from_attributes = True


class ApkCompareScanRef(BaseModel):
    id: str
    filename: str


class DexClassSummaryOut(BaseModel):
    name: str
    superclass: Optional[str] = None
    method_count: int = 0
    field_count: int = 0


class DexClassChangedOut(BaseModel):
    name: str
    a: DexClassSummaryOut
    b: DexClassSummaryOut


class DexClassDiffOut(BaseModel):
    only_in_a: list[DexClassSummaryOut] = []
    only_in_a_total: int = 0
    only_in_b: list[DexClassSummaryOut] = []
    only_in_b_total: int = 0
    changed: list[DexClassChangedOut] = []
    changed_total: int = 0
    common_total: int = 0


class ApkCompareResponse(BaseModel):
    a: ApkCompareScanRef
    b: ApkCompareScanRef
    files: FileDiffOut
    classes: DexClassDiffOut


# ---------------------------------------------------------------------------
# reFlutter
# ---------------------------------------------------------------------------


class ReflutterJobOut(BaseModel):
    id: str
    platform: str
    original_filename: str
    size_bytes: int
    mode: str
    proxy_ip: Optional[str] = None
    sign_requested: bool = False
    signed: bool = False
    status: str
    progress_pct: int
    message: Optional[str] = None
    error_message: Optional[str] = None
    output_log: Optional[str] = None
    snapshot_hash: Optional[str] = None
    artifact_filename: Optional[str] = None
    has_artifact: bool = False
    created_at: datetime
    finished_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class DumpDartOut(BaseModel):
    id: str
    reflutter_job_id: Optional[str] = None
    original_filename: str
    size_bytes: int
    parsed: Any
    created_at: datetime


class ReflutterCompletePayload(BaseModel):
    success: bool
    error_message: Optional[str] = None
    output_log: Optional[str] = None
    snapshot_hash: Optional[str] = None
    artifact_path: Optional[str] = None
    artifact_filename: Optional[str] = None
    signed: bool = False


class DumpDartSummaryOut(BaseModel):
    id: str
    reflutter_job_id: Optional[str] = None
    original_filename: str
    size_bytes: int
    stats: Any
    created_at: datetime
