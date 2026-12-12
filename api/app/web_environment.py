"""Identify environment settings and potential secrets in saved client source."""

import re
from urllib.parse import parse_qsl, urlsplit

MAX_FINDINGS = 300
_CONFIG_NAME = re.compile(
    r"(?:^|/)(?:env(?:ironment)?|app[._-]?config|runtime[._-]?config|config)"
    r"(?:[._-][\w-]+)*\.(?:json|m?js|ts)$", re.I,
)
_ASSIGNMENT = re.compile(
    r"""(?<![\w$])(?P<key_quote>["']?)(?P<key>[\w$.-]{1,100})(?P=key_quote)"""
    r"""\s{0,40}(?:=(?!=|>)|:)\s{0,40}"""
    r"""(?:(?P<quote>["'`])(?P<value>(?:\\[^\r\n]|(?![\x00-\x1f])(?!(?P=quote))[^\\]){0,4096})(?P=quote)"""
    r"""|(?P<flag>true\b|false\b|![01](?!\d)))""",
)
_SECRET_KEY = re.compile(
    r"(?:password|passwd|passphrase|clientsecret|appsecret|secretkey|privatekey|signingkey|apikey|"
    r"accesstoken|refreshtoken|authtoken|bearertoken|sessiontoken|apitoken|connectionstring)$"
)
_CONFIG_KEY = re.compile(
    r"(?:production|environment|environmentname|stage|apibaseurl|api(?:url|host|endpoint)|"
    r"backend(?:url|host|endpoint)|graphql(?:url|endpoint)|baseurl|authdomain|issuer|clientid|projectid)$"
)
_PLACEHOLDER = re.compile(
    r"(?:<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|change[-_ ]?me|replace[-_ ]?me|"
    r"your[-_ ].*|redacted|undefined|null|x{3,}|\*{3,})", re.I,
)


def is_config_path(value: str) -> bool:
    try:
        return bool(_CONFIG_NAME.search(urlsplit(value).path))
    except ValueError:
        return False


def json_config_link(value: str) -> bool:
    return is_config_path(value) and urlsplit(value).path.lower().endswith(".json")


def _secret(key: str, value: str) -> bool:
    if key in {"secret", "token", "authorization", "credential", "credentials"} or _SECRET_KEY.search(key):
        return True
    if value.startswith(("Bearer ", "-----BEGIN ", "ghp_", "github_pat_", "sk_live_")):
        return True
    if "://" in value:
        try:
            url = urlsplit(value)
            if url.username is not None:
                return True
            for parameter, _ in parse_qsl(url.query):
                name = re.sub(r"[^a-z\d]", "", parameter.lower())
                if name in {"key", "secret", "token", "sig", "signature"} or _SECRET_KEY.search(name):
                    return True
        except ValueError:
            return False
    return False


def scan_settings(source: str, path: str, *, redact: bool = False) -> tuple[list[dict], str]:
    config = is_config_path(path)
    findings = []
    redactions = []
    previous = 0
    line = 1
    for match in _ASSIGNMENT.finditer(source):
        name = match["key"]
        key = re.sub(r"[^a-z\d]", "", name.lower())
        value = match["value"] if match["value"] is not None else match["flag"]
        if not value or not value.strip():
            continue
        sensitive = match["value"] is not None and _secret(key, value)
        if sensitive and redact:
            redactions.append(match.span("value"))
        if len(findings) >= MAX_FINDINGS:
            if redact:
                continue
            break
        if sensitive and _PLACEHOLDER.fullmatch(value):
            continue
        if not sensitive and not (config or _CONFIG_KEY.search(key)):
            continue
        line += source.count("\n", previous, match.start())
        previous = match.start()
        findings.append({
            "name": name, "secret": sensitive, "line": line,
            "value": None if sensitive else {"!0": "true", "!1": "false"}.get(value, value[:300]),
        })
    if redact and redactions:
        parts = []
        previous = 0
        for start, end in redactions:
            parts.extend((source[previous:start], "[redacted]"))
            previous = end
        parts.append(source[previous:])
        source = "".join(parts)
    return findings, source


def environment_findings(files: list[dict]) -> tuple[list[dict], bool]:
    all_findings = []
    for file_id, file in enumerate(files):
        if file["kind"] not in {"page", "script", "config"}:
            continue
        findings = file.get("environment_findings")
        if findings is None:
            findings, _ = scan_settings(file["source"], file["url"])
        all_findings.extend({"file_id": file_id, **finding} for finding in findings)
    all_findings.sort(key=lambda finding: (not finding["secret"], finding["file_id"], finding["line"]))
    return all_findings[:MAX_FINDINGS], len(all_findings) >= MAX_FINDINGS
