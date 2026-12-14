"""Find endpoint references in saved source without making network requests."""

import re
from heapq import merge
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_REFERENCES = 500
_HTTP_METHOD = r"GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS"
_CALL = re.compile(
    r"(?<![\w$.])(?:(?:window\s*\.\s*)?fetch\s*\(\s*"
    r"|axios\s*\.\s*(?P<axios>get|post|put|patch|delete|head|options)\s*\(\s*"
    rf"|[\w$]+\s*\.\s*open\s*\(\s*['\"](?P<xhr>{_HTTP_METHOD})['\"]\s*,\s*)",
    re.IGNORECASE,
)
_LITERAL = re.compile(r"""(?P<quote>["'`])(?P<url>(?:\\/|[^"'\x60\s\\<>]){1,2048})(?P=quote)""")
_FETCH_METHOD = re.compile(rf"""\s*,\s*\{{\s*["']?method["']?\s*:\s*["']({_HTTP_METHOD})["']""", re.I)
_API_PATH = re.compile(r"(?:^|/)(?:api(?:/|$)|graphql(?:/|$)|v[0-9]+(?:/|$))", re.I)
_WEB_ADDRESS = re.compile(r"https?://[^/\s?#]+", re.I)
_STATIC_SUFFIX = re.compile(r"\.(?:css|m?js|png|svg|jpg|jpeg|webp|ico|woff2?|ttf|html?|map)(?:[?#]|$)", re.I)


def _endpoint(value: str, *, explicit: bool) -> str | None:
    value = value.strip().replace(r"\/", "/")
    if not value or len(value) > 2048 or re.search(r"\s|[<>]|[\x00-\x1f\x7f]", value):
        return None
    path = _WEB_ADDRESS.sub("", value, count=1)
    if ":" in path.split("/", 1)[0] or value.startswith(("#", "?")):
        return None
    is_api = _API_PATH.search(re.split(r"[?#]", path, maxsplit=1)[0])
    if _STATIC_SUFFIX.search(path) or (not explicit and (not is_api or "/" not in value)):
        return None
    return value


def _script_references(source: str):
    # Calls add evidence and sometimes a method. Quoted API-shaped strings
    # also catch configuration values and references in minified bundles.
    exact = {}
    for match in _CALL.finditer(source):
        literal = _LITERAL.match(source, match.end())
        if literal is None:
            continue
        value = _endpoint(literal["url"], explicit=True)
        if value is None:
            continue
        method = match["axios"] or match["xhr"]
        if not method:
            options = _FETCH_METHOD.match(source, literal.end())
            if options:
                method = options[1]
            elif source[literal.end():literal.end() + 100].lstrip().startswith(")"):
                method = "GET"
        exact[literal.start()] = (value, method.upper() if method else None, "Request call")
        if len(exact) > MAX_REFERENCES:
            break
    def literals():
        for literal in _LITERAL.finditer(source):
            if literal.start() not in exact and (value := _endpoint(literal["url"], explicit=False)):
                yield literal.start(), value, None, "API path"

    calls = ((position, *reference) for position, reference in exact.items())
    yield from merge(calls, literals(), key=lambda row: row[0])


class _HTMLReferences(HTMLParser):
    def __init__(self, record):
        super().__init__()
        self.record = record
        self.inline_script = False

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        line = self.getpos()[0]
        if tag == "script":
            self.inline_script = not attrs.get("src")
        if tag == "form" and (action := attrs.get("action")):
            if value := _endpoint(action, explicit=True):
                method = (attrs.get("method") or "GET").upper()
                self.record(value, method if method in {"GET", "POST"} else None, line, "Form action")
        for attr in ("href", "data-url", "data-endpoint", "data-api-url"):
            if (raw := attrs.get(attr)) and (value := _endpoint(raw, explicit=False)):
                self.record(value, None, line, "API path")

    def handle_endtag(self, tag):
        if tag == "script":
            self.inline_script = False

    def handle_data(self, data):
        if self.inline_script:
            _record_script(data, self.getpos()[0], self.record)


def _record_script(source, first_line, record):
    previous = 0
    line = first_line
    for position, value, method, evidence in _script_references(source):
        line += source.count("\n", previous, position)
        previous = position
        record(value, method, line, evidence)


class _ReferenceLimit(Exception):
    pass


def destination_server(reference: str, page: str | None = None) -> str | None:
    """Return an origin only when the literal or source origin provides one."""
    try:
        source = urlsplit(page or "")
        endpoint = urlsplit(reference)
        if endpoint.netloc:
            scheme = endpoint.scheme or source.scheme
            if scheme in {"http", "https"} and endpoint.hostname and not any(
                char in endpoint.netloc for char in "$`{}"
            ):
                hostname = endpoint.hostname
                host = f"[{hostname}]" if ":" in hostname else hostname
                default_port = 443 if scheme == "https" else 80
                port = f":{endpoint.port}" if endpoint.port not in {None, default_port} else ""
                return f"{scheme}://{host}{port}"
            return None
        if endpoint.scheme or reference.startswith(("$", "`")) or not source.hostname:
            return None
        if source.scheme in {"http", "https"}:
            return f"{source.scheme}://{source.netloc.rsplit('@', 1)[-1]}"
    except ValueError:
        pass
    return None


def find_endpoints(files: list[dict]) -> tuple[list[dict], bool]:
    found = {}
    truncated = False
    try:
        for file_id, file in enumerate(files):
            def record(value, method, line, evidence):
                key = (file_id, value, method)
                if key not in found:
                    if len(found) >= MAX_REFERENCES:
                        raise _ReferenceLimit
                    found[key] = {"endpoint": value, "method": method, "file_id": file_id,
                                  "line": line, "evidence": evidence,
                                  "destination": destination_server(value, file["url"])}

            if file["kind"] == "page":
                parser = _HTMLReferences(record)
                parser.feed(file["source"])
                parser.close()
            elif file["kind"] in {"script", "config"}:
                _record_script(file["source"], 1, record)
    except _ReferenceLimit:
        truncated = True

    known = {(row["file_id"], row["endpoint"]) for row in found.values() if row["method"]}
    rows = [row for row in found.values() if row["method"] or row["evidence"] != "API path"
            or (row["file_id"], row["endpoint"]) not in known]
    return sorted(rows, key=lambda row: (row["endpoint"], row["file_id"], row["line"])), truncated
