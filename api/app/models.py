import uuid
from datetime import datetime

from sqlalchemy import Column, String, Integer, BigInteger, DateTime, ForeignKey, Text, Boolean
from sqlalchemy.orm import relationship

from .db import Base


def gen_id() -> str:
    return uuid.uuid4().hex


class IPA(Base):
    __tablename__ = "ipas"

    id = Column(String, primary_key=True, default=gen_id)
    original_filename = Column(String, nullable=False)
    sha256 = Column(String, nullable=True)
    size_bytes = Column(Integer, nullable=False)
    storage_path = Column(String, nullable=False)
    status = Column(String, default="pending")  # pending, extracting, ready, failed
    error_message = Column(Text, nullable=True)
    objc_warnings_json = Column(Text, nullable=True)
    binary_stats_json = Column(Text, nullable=True)  # main binary's code-size stats; null for scans analysed before this existed
    macho_inventory_json = Column(Text, nullable=True)  # lazy UUID inventory for crash symbolication
    uploaded_at = Column(DateTime, default=datetime.utcnow)

    file_tree_nodes = relationship("FileTreeNode", back_populates="ipa", cascade="all, delete-orphan")
    plists = relationship("PlistRecord", back_populates="ipa", cascade="all, delete-orphan")
    jobs = relationship("Job", back_populates="ipa", cascade="all, delete-orphan")
    objc_classes = relationship("ObjCClass", cascade="all, delete-orphan")
    symbols = relationship("SymbolEntry", cascade="all, delete-orphan")
    disasm_results = relationship("DisasmResult", cascade="all, delete-orphan")
    dynamic_traces = relationship("DynamicTrace", cascade="all, delete-orphan")
    member_analyses = relationship("MachOMemberAnalysis", cascade="all, delete-orphan")


class FileTreeNode(Base):
    __tablename__ = "file_tree_nodes"

    id = Column(String, primary_key=True, default=gen_id)
    ipa_id = Column(String, ForeignKey("ipas.id"), nullable=False)
    parent_path = Column(String, nullable=True)
    path = Column(String, nullable=False)  # path relative to Payload/, e.g. "MyApp.app/Info.plist"
    name = Column(String, nullable=False)
    kind = Column(String, nullable=False)  # "file" | "dir"
    size_bytes = Column(Integer, nullable=True)
    mime_guess = Column(String, nullable=True)
    is_main_binary = Column(Boolean, default=False)

    ipa = relationship("IPA", back_populates="file_tree_nodes")


class PlistRecord(Base):
    __tablename__ = "plists"

    id = Column(String, primary_key=True, default=gen_id)
    ipa_id = Column(String, ForeignKey("ipas.id"), nullable=False)
    node_path = Column(String, nullable=False)
    kind = Column(String, nullable=False)  # "info" | "entitlements" | "other"
    parsed_json = Column(Text, nullable=False)  # JSON-encoded

    ipa = relationship("IPA", back_populates="plists")


class ObjCClass(Base):
    __tablename__ = "objc_classes"

    id = Column(String, primary_key=True, default=gen_id)
    ipa_id = Column(String, ForeignKey("ipas.id"), nullable=False)
    name = Column(String, nullable=False)
    superclass = Column(String, nullable=True)
    superclass_resolved = Column(Boolean, default=False)
    data_json = Column(Text, nullable=False)  # {instance_methods, class_methods, properties, protocols, ivars}


class SymbolEntry(Base):
    __tablename__ = "symbols"

    id = Column(String, primary_key=True, default=gen_id)
    ipa_id = Column(String, ForeignKey("ipas.id"), nullable=False)
    name = Column(String, nullable=False)
    address = Column(BigInteger, nullable=False)
    source = Column(String, nullable=True)
    imported_name = Column(String, nullable=True)
    aliases_json = Column(Text, nullable=True)
    size = Column(Integer, nullable=True)  # bytes of code, up to the next function start


class DisasmResult(Base):
    __tablename__ = "disasm_results"

    id = Column(String, primary_key=True, default=gen_id)
    ipa_id = Column(String, ForeignKey("ipas.id"), nullable=False)
    address = Column(BigInteger, nullable=False)
    name = Column(String, nullable=True)
    size = Column(Integer, nullable=True)
    signature = Column(String, nullable=True)
    data_json = Column(Text, nullable=False)  # {ops, calls_out, callers_in}


class MachOMemberAnalysis(Base):
    """Cache one function index or detail per archive member and exact slice."""
    __tablename__ = "macho_member_analyses"

    ipa_id = Column(String, ForeignKey("ipas.id"), primary_key=True)
    member = Column(String, primary_key=True)
    slice_offset = Column(BigInteger, primary_key=True)
    address = Column(BigInteger, primary_key=True)  # -1 is the function index
    job_id = Column(String, nullable=False, unique=True)
    image_json = Column(Text, nullable=False)
    data_json = Column(Text, nullable=True)
    error = Column(Text, nullable=True)
    started_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class Job(Base):
    __tablename__ = "jobs"

    id = Column(String, primary_key=True, default=gen_id)
    ipa_id = Column(String, ForeignKey("ipas.id"), nullable=False)
    celery_task_id = Column(String, nullable=True)
    phase = Column(String, default="extract")
    context_address = Column(BigInteger, nullable=True)  # which function, for phase="disasm" jobs
    status = Column(String, default="queued")  # queued, running, done, failed
    progress_pct = Column(Integer, default=0)
    message = Column(String, nullable=True)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    dynamic_config_json = Column(Text, nullable=True)  # request params, for phase="dynamic" jobs
    stop_requested = Column(Boolean, default=False)  # set by the user; polled by frida-bridge

    ipa = relationship("IPA", back_populates="jobs")


class DynamicTrace(Base):
    __tablename__ = "dynamic_traces"

    id = Column(String, primary_key=True, default=gen_id)
    ipa_id = Column(String, ForeignKey("ipas.id"), nullable=False)
    job_id = Column(String, ForeignKey("jobs.id"), nullable=False)
    seq = Column(Integer, nullable=False)  # ordering within a run
    ts_offset_ms = Column(Integer, nullable=False)  # ms since run start
    category = Column(String, nullable=False)  # objc_call | network | keychain | crypto | lifecycle | error
    summary = Column(String, nullable=False)  # one-line label for the list view
    detail_json = Column(Text, nullable=False)  # category-specific structured detail


# ---------------------------------------------------------------------------
# Android (APK) — parallel to the IPA tables above rather than a shared/
# polymorphic schema, so none of this touches the working iOS models/routes.
# ---------------------------------------------------------------------------


class APK(Base):
    __tablename__ = "apks"

    id = Column(String, primary_key=True, default=gen_id)
    original_filename = Column(String, nullable=False)
    sha256 = Column(String, nullable=True)
    size_bytes = Column(Integer, nullable=False)
    storage_path = Column(String, nullable=False)
    status = Column(String, default="pending")  # pending, extracting, ready, failed
    error_message = Column(Text, nullable=True)
    warnings_json = Column(Text, nullable=True)
    security_manifest_json = Column(Text, nullable=True)
    security_signature_json = Column(Text, nullable=True)
    app_name = Column(String, nullable=True)
    package_name = Column(String, nullable=True)
    version_name = Column(String, nullable=True)
    version_code = Column(String, nullable=True)
    min_sdk_version = Column(String, nullable=True)
    target_sdk_version = Column(String, nullable=True)
    uploaded_at = Column(DateTime, default=datetime.utcnow)

    file_tree_nodes = relationship("ApkFileTreeNode", back_populates="apk", cascade="all, delete-orphan")
    manifest = relationship("ManifestRecord", back_populates="apk", cascade="all, delete-orphan")
    jobs = relationship("AndroidJob", back_populates="apk", cascade="all, delete-orphan")
    dex_classes = relationship("DexClass", cascade="all, delete-orphan")
    flutter_results = relationship("AndroidFlutterResult", cascade="all, delete-orphan")
    package_results = relationship("AndroidPackageResult", cascade="all, delete-orphan")
    decompiled_sources = relationship("DecompiledSource", cascade="all, delete-orphan")


class AndroidPackageResult(Base):
    """Cached read-only package metadata per operation and archive member."""

    __tablename__ = "android_package_results"
    apk_id = Column(String, ForeignKey("apks.id"), primary_key=True)
    operation = Column(String, primary_key=True)
    argument = Column(String, primary_key=True)
    job_id = Column(String, unique=True, nullable=False, default=gen_id)
    started_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    data_json = Column(Text, nullable=True)
    error = Column(Text, nullable=True)
    error_code = Column(String, nullable=True)


class AndroidFlutterResult(Base):
    __tablename__ = "android_flutter_results"

    apk_id = Column(String, ForeignKey("apks.id"), primary_key=True)
    member = Column(String, primary_key=True)
    address = Column(BigInteger, primary_key=True)  # -1 identifies the library index
    names_version = Column(Integer, nullable=True)
    job_id = Column(String, unique=True, nullable=False, default=gen_id)
    started_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    data_json = Column(Text, nullable=True)
    error = Column(Text, nullable=True)


class ApkFileTreeNode(Base):
    __tablename__ = "apk_file_tree_nodes"

    id = Column(String, primary_key=True, default=gen_id)
    apk_id = Column(String, ForeignKey("apks.id"), nullable=False)
    parent_path = Column(String, nullable=True)
    path = Column(String, nullable=False)
    name = Column(String, nullable=False)
    kind = Column(String, nullable=False)  # "file" | "dir"
    size_bytes = Column(Integer, nullable=True)
    mime_guess = Column(String, nullable=True)
    is_main_binary = Column(Boolean, default=False)  # classes.dex / classesN.dex

    apk = relationship("APK", back_populates="file_tree_nodes")


class ManifestRecord(Base):
    __tablename__ = "manifest_records"

    id = Column(String, primary_key=True, default=gen_id)
    apk_id = Column(String, ForeignKey("apks.id"), nullable=False)
    parsed_json = Column(Text, nullable=False)  # package, permissions, components, sdk levels, etc.

    apk = relationship("APK", back_populates="manifest")


class DexClass(Base):
    __tablename__ = "dex_classes"

    id = Column(String, primary_key=True, default=gen_id)
    apk_id = Column(String, ForeignKey("apks.id"), nullable=False)
    name = Column(String, nullable=False)  # dotted, e.g. com.foo.Bar$Inner
    superclass = Column(String, nullable=True)
    access_flags = Column(String, nullable=True)
    data_json = Column(Text, nullable=False)  # {interfaces, methods: [...], fields: [...]}


class DecompiledSource(Base):
    __tablename__ = "decompiled_sources"

    id = Column(String, primary_key=True, default=gen_id)
    apk_id = Column(String, ForeignKey("apks.id"), nullable=False)
    class_name = Column(String, nullable=False)
    java_code = Column(Text, nullable=True)
    java_error = Column(Text, nullable=True)
    smali_code = Column(Text, nullable=True)
    smali_error = Column(Text, nullable=True)
    truncated = Column(Boolean, default=False)


class AndroidJob(Base):
    __tablename__ = "android_jobs"

    id = Column(String, primary_key=True, default=gen_id)
    apk_id = Column(String, ForeignKey("apks.id"), nullable=False)
    celery_task_id = Column(String, nullable=True)
    phase = Column(String, default="extract")  # extract, decompile
    context_class_name = Column(String, nullable=True)  # which class, for phase="decompile" jobs
    status = Column(String, default="queued")  # queued, running, done, failed
    progress_pct = Column(Integer, default=0)
    message = Column(String, nullable=True)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)

    apk = relationship("APK", back_populates="jobs")


# ---------------------------------------------------------------------------
# reFlutter — patches a Flutter app's engine (via the `reflutter` CLI in the
# dedicated egress-enabled `reflutter` service) and, separately, parses the
# `dump.dart` a patched build emits on-device. Parallel/self-contained tables
# like the Android ones above — this never touches the IPA/APK analysis tables,
# and a reFlutter input is its own uploaded copy (the patcher repackages it).
# ---------------------------------------------------------------------------


class ReflutterJob(Base):
    __tablename__ = "reflutter_jobs"

    id = Column(String, primary_key=True, default=gen_id)
    platform = Column(String, nullable=False)  # "ios" | "android"
    original_filename = Column(String, nullable=False)
    sha256 = Column(String, nullable=True)
    size_bytes = Column(Integer, nullable=False)
    input_path = Column(String, nullable=False)  # the uploaded .ipa/.apk we patch
    mode = Column(String, nullable=False)  # "traffic" | "snapshot"
    proxy_ip = Column(String, nullable=True)  # Burp IP[:port], only for mode="traffic"
    sign_requested = Column(Boolean, default=False)  # user asked to debug-sign (Android only)
    signed = Column(Boolean, default=False)  # whether the delivered artifact is actually signed
    celery_task_id = Column(String, nullable=True)
    status = Column(String, default="queued")  # queued, running, done, failed
    progress_pct = Column(Integer, default=0)
    message = Column(String, nullable=True)
    error_message = Column(Text, nullable=True)
    output_log = Column(Text, nullable=True)  # reflutter stdout/stderr
    snapshot_hash = Column(String, nullable=True)  # Dart snapshot hash, parsed from output
    artifact_path = Column(String, nullable=True)  # patched RE file on the shared volume
    artifact_filename = Column(String, nullable=True)  # name to offer on download
    created_at = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)

    dumps = relationship("DumpDart", cascade="all, delete-orphan")


class DumpDart(Base):
    __tablename__ = "dump_darts"

    id = Column(String, primary_key=True, default=gen_id)
    # Optional: a dump.dart can be uploaded standalone, or tied to the job
    # whose patched build produced it. ondelete is enforced in the route, since
    # SQLite FKs aren't on by default here.
    reflutter_job_id = Column(String, ForeignKey("reflutter_jobs.id"), nullable=True)
    original_filename = Column(String, nullable=False)
    size_bytes = Column(Integer, nullable=False)
    parsed_json = Column(Text, nullable=False)  # {libraries: [...], stats, unparsed_lines}
    created_at = Column(DateTime, default=datetime.utcnow)
