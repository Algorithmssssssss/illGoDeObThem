"""Bounded, unauthenticated capture of same-origin web source."""

import http.client
import ipaddress
import os
import re
import socket
import ssl
from collections import deque
from html.parser import HTMLParser
from time import monotonic
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from .web_environment import json_config_link, scan_settings

MAX_REQUESTS = 30
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_SCRIPT_BYTES = 5 * 1024 * 1024
MAX_CAPTURE_BYTES = 10 * 1024 * 1024
HTML = {"text/html", "application/xhtml+xml"}
# JavaScript module specifiers with literal paths. Runtime observation fills
# in filenames assembled by bundlers or app code.
_MODULE_IMPORT = re.compile(
    r"""(?<![\w$.])(?:import\s*\(\s*|(?:import|export)\s*(?:[\w*{},\s$]{1,250}\bfrom\s*)?)"""
    r"""(?P<quote>["'])(?P<path>(?:\./|\.\./|/|https?://)[^"'\s<>]{1,2048})(?P=quote)"""
)
MIME_TYPES = {
    "page": HTML,
    "script": {"text/javascript", "application/javascript", "application/ecmascript", "text/ecmascript"},
    "style": {"text/css"},
    "config": {"application/json", "text/json"},
    "map": {"application/json", "text/json", "text/plain", "application/octet-stream"},
}
TLS_CONTEXT = ssl.create_default_context()
INTERNAL_HOSTS = frozenset(
    item.strip().lower().rstrip(".") for item in os.environ.get("WEBDEOB_INTERNAL_HOSTS", "").split(",") if item.strip()
)
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
BLOCKED_IPV6 = tuple(ipaddress.ip_network(net) for net in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16"))


def _configured_networks():
    networks = []
    for item in os.environ.get("WEBDEOB_INTERNAL_NETWORKS", "").split(","):
        if not item.strip():
            continue
        try:
            network = ipaddress.ip_network(item.strip())
            if not any(network.version == private.version and network.subnet_of(private)
                       for private in PRIVATE_NETWORKS):
                raise ValueError
        except ValueError as exc:
            raise ValueError("WEBDEOB_INTERNAL_NETWORKS must contain RFC1918 or IPv6 ULA CIDRs.") from exc
        networks.append(network)
    return tuple(networks)


INTERNAL_NETWORKS = _configured_networks()


class CaptureError(ValueError):
    pass


def _is_dns_name(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # The system resolver also accepts abbreviated, integer, or hex IPv4
        # literals that ipaddress does not accept.
        try:
            socket.inet_aton(host)
        except OSError:
            return True
    return False


def _internal_allowed(host: str, port: int, default_port: int) -> bool:
    return _is_dns_name(host) and (
        f"{host}:{port}" in INTERNAL_HOSTS
        or (port == default_port and host in INTERNAL_HOSTS)
    )


def normalize_url(value: str) -> str:
    if len(value) > 4096 or re.search(r"[\x00-\x20\x7f\\]", value):
        raise CaptureError("Use an HTTP or HTTPS URL without spaces or control characters.")
    try:
        url = urlsplit(value)
        scheme = url.scheme.lower()
        default_port = {"https": 443, "http": 80}.get(scheme)
        if not default_port or not url.hostname or url.username is not None or url.password is not None:
            raise ValueError
        port = default_port if url.port is None else url.port
        if port == 0:
            raise ValueError
        host = url.hostname.rstrip(".").encode("idna").decode().lower()
        if ":" in host:
            host = str(ipaddress.IPv6Address(host))
            if "%" in host:
                raise ValueError
        elif not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", host):
            raise ValueError
    except (ValueError, UnicodeError) as exc:
        raise CaptureError("Use a valid HTTP or HTTPS URL.") from exc
    if port != default_port and not (_internal_allowed(host, port, default_port)
                                     or (INTERNAL_NETWORKS and _is_dns_name(host))):
        raise CaptureError("Custom ports require an approved internal hostname or subnet.")
    netloc = f"[{host}]" if ":" in host else host
    if port != default_port:
        netloc = f"{netloc}:{port}"
    path = quote(url.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(url.query, safe="/%?:@!$&'()*+,;=-._~")
    return urlunsplit((scheme, netloc, path, query, ""))


def _origin(url: str) -> tuple[str, str]:
    parsed = urlsplit(url)
    return parsed.scheme, parsed.netloc


def _is_public_ip(ip) -> bool:
    return ip.is_global and not ip.is_multicast and not ip.is_reserved and not (
        isinstance(ip, ipaddress.IPv6Address)
        and (ip.ipv4_mapped or any(ip in net for net in BLOCKED_IPV6))
    )


def _allowed_addresses(host: str, port: int, default_port: int) -> list[str]:
    addresses = [entry[4][0] for entry in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    if not addresses:
        raise CaptureError("The URL did not resolve.")

    ips = [ipaddress.ip_address(address) for address in addresses]
    if _internal_allowed(host, port, default_port):
        if not all(_is_public_ip(ip) or any(ip in network for network in PRIVATE_NETWORKS) for ip in ips):
            raise CaptureError("An allowlisted DNS name must resolve to public, RFC1918, or IPv6 ULA addresses.")
    elif (INTERNAL_NETWORKS and _is_dns_name(host)
          and all(any(ip in network for network in INTERNAL_NETWORKS) for ip in ips)):
        # Require every DNS answer to stay inside the approved subnets.
        pass
    elif port != default_port:
        raise CaptureError("Custom ports require a hostname that resolves only to approved internal subnets.")
    elif not all(_is_public_ip(ip) for ip in ips):
        raise CaptureError("Private DNS targets require an approved hostname or subnet.")
    return sorted(set(addresses), key=lambda address: ":" in address)


def validate_capture_target(url: str) -> None:
    parsed = urlsplit(url)
    default_port = 443 if parsed.scheme == "https" else 80
    try:
        _allowed_addresses(parsed.hostname, parsed.port or default_port, default_port)
    except OSError as exc:
        raise CaptureError("The website hostname could not be resolved from Docker.") from exc


def _fetch(url: str, kind: str, deadline: float, allowance: int) -> tuple[str | None, dict | None]:
    parsed = urlsplit(url)
    default_port = 443 if parsed.scheme == "https" else 80
    port = default_port if parsed.port is None else parsed.port
    addresses = _allowed_addresses(parsed.hostname, port, default_port)
    timeout = min(4, deadline - monotonic())
    if timeout <= 0:
        raise CaptureError("Capture time limit reached.")
    # Connect to the validated address directly. TLS and Host use the original hostname.
    connection = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)
    connection.auto_open = 0
    for address in addresses:
        timeout = min(4, deadline - monotonic())
        if timeout <= 0:
            raise CaptureError("Capture time limit reached.")
        try:
            connection.sock = socket.create_connection((address, port), timeout)
            break
        except OSError:
            continue
    if connection.sock is None:
        raise CaptureError("Could not connect to the website.")
    try:
        if parsed.scheme == "https":
            connection.sock = TLS_CONTEXT.wrap_socket(connection.sock, server_hostname=parsed.hostname)
        target = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        connection.request("GET", target, headers={
            "Host": parsed.netloc, "User-Agent": "WebDeOb/1.0",
            "Accept-Encoding": "identity", "Connection": "close",
            "Accept": ", ".join(sorted(MIME_TYPES[kind])),
        })
        with connection.getresponse() as response:
            if response.status in {301, 302, 303, 307, 308} and response.getheader("Location"):
                return urljoin(url, response.getheader("Location")), None
            if response.status != 200:
                raise CaptureError(f"Server returned HTTP {response.status}.")
            content_type = response.headers.get_content_type()
            if content_type not in MIME_TYPES[kind] or response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise CaptureError("Response type or encoding did not match the expected static file.")
            limit = min(MAX_SCRIPT_BYTES if kind in {"script", "map"} else MAX_FILE_BYTES, allowance)
            data = bytearray()
            while True:
                if monotonic() >= deadline:
                    raise CaptureError("Capture time limit reached.")
                chunk = response.read1(min(65536, limit + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > limit:
                    raise CaptureError("Response exceeded the capture size limit.")
            charset = response.headers.get_content_charset() or "utf-8"
            try:
                source = data.decode(charset, errors="replace")
            except (LookupError, ValueError):
                source = data.decode("utf-8", errors="replace")
            file = {"url": url, "kind": kind, "content_type": content_type, "size": len(data), "source": source}
            if kind == "config":
                file["environment_findings"], file["source"] = scan_settings(source, url, redact=True)
            return None, file
    finally:
        connection.close()


def _script_links(source: str):
    for match in _MODULE_IMPORT.finditer(source):
        reference = match["path"]
        try:
            path = urlsplit(reference).path.lower()
        except ValueError:
            continue
        if path.endswith((".js", ".mjs")):
            yield "script", reference
        elif path.endswith(".css"):
            yield "style", reference


class SourceLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.preloads = []
        self.base = None
        self.inline_module = False

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == "base" and self.base is None and attrs.get("href"):
            self.base = attrs["href"]
        if len(self.links) + len(self.preloads) >= 1000:
            return
        if tag in {"a", "area"} and attrs.get("href") and "download" not in attrs:
            href = attrs["href"]
            self.links.append(("config" if json_config_link(href) else "page", href))
        elif tag == "script":
            if attrs.get("src"):
                self.links.append(("script", attrs["src"]))
            self.inline_module = not attrs.get("src") and attrs.get("type") == "module"
        elif tag == "link" and (href := attrs.get("href")):
            rel = (attrs.get("rel") or "").lower().split()
            if "modulepreload" in rel or ("preload" in rel and attrs.get("as") == "script"):
                self.preloads.append(("script", href))
            elif "stylesheet" in rel or ("preload" in rel and attrs.get("as") == "style"):
                self.links.append(("style", href))
            elif attrs.get("as") == "fetch" and json_config_link(href):
                self.links.append(("config", href))

    def handle_endtag(self, tag):
        if tag == "script":
            self.inline_module = False

    def handle_data(self, data):
        if self.inline_module:
            for link in _script_links(data):
                if len(self.links) == 1000:
                    break
                self.links.append(link)


def _crawl(start_url: str, queue: deque, seen: set[str], *, strict_start: bool, remaining: int):
    origin = _origin(start_url)
    deadline = monotonic() + 25
    files, notes = [], []
    attempts = 0
    while queue and attempts < MAX_REQUESTS and remaining > 0 and monotonic() < deadline:
        url, kind, redirects = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        attempts += 1
        try:
            redirect, file = _fetch(url, kind, deadline, remaining)
            if redirect:
                target = normalize_url(redirect)
                if _origin(target) != origin or redirects >= 4 or target in seen:
                    raise CaptureError("Redirect left the starting origin or exceeded the redirect limit.")
                queue.appendleft((target, kind, redirects + 1))
                continue
        except (OSError, http.client.HTTPException, CaptureError) as exc:
            message = str(exc) if isinstance(exc, CaptureError) else "Could not fetch this URL."
            if strict_start and not files:
                raise CaptureError(message) from exc
            notes.append(f"{url} · {message}")
            continue
        files.append(file)
        remaining -= file["size"]
        base = url
        if kind == "page":
            parser = SourceLinks()
            parser.feed(file["source"])
            try:
                base = urljoin(url, parser.base) if parser.base else url
            except ValueError:
                pass
            assets = [link for link in parser.links if link[0] != "page"]
            pages = [link for link in parser.links if link[0] == "page"]
            links = [*assets, *parser.preloads[:12], *pages, *parser.preloads[12:]]
        elif kind == "script":
            links = _script_links(file["source"])
        else:
            continue

        pending = []
        for linked_kind, href in links:
            try:
                linked = normalize_url(urljoin(base, href.strip()))
            except ValueError:
                continue
            if _origin(linked) == origin and linked not in seen and not (linked_kind == "page" and urlsplit(linked).query):
                # Keep a few queue slots available for newly discovered
                # imports, without starving the original page on large sites.
                if len(pending) >= (40 if kind == "script" else 500):
                    break
                pending.append((linked, linked_kind, 0))
        if kind == "script":
            queue.extendleft(reversed(pending))
        else:
            queue.extend(pending)
    if any(url not in seen for url, _, _ in queue):
        notes.append("Capture stopped at its request, time, or size limit.")
    return files, notes


def capture(start_url: str) -> tuple[list[dict], list[str]]:
    start_url = normalize_url(start_url)
    return _crawl(start_url, deque([(start_url, "page", 0)]), set(),
                  strict_start=True, remaining=MAX_CAPTURE_BYTES)


def capture_observed_sources(start_url: str, resources: list[tuple[str, str]], existing: list[dict]):
    start_url = normalize_url(start_url)
    origin = _origin(start_url)
    seen = {file["url"] for file in existing}
    # The recorder supplies paths without query strings. Preserve the saved
    # version when it was already fetched from a versioned source URL.
    seen.update(urlsplit(url)._replace(query="").geturl() for url in list(seen))
    queue = deque()
    for kind, value in resources:
        try:
            url = normalize_url(value)
            parsed = urlsplit(url)
        except ValueError:
            continue
        if _origin(url) != origin or parsed.query:
            continue
        suffixes = (".js", ".mjs") if kind == "script" else (".css",)
        if parsed.path.lower().endswith(suffixes):
            queue.append((url, kind, 0))
    remaining = 2 * MAX_CAPTURE_BYTES - sum(file["size"] for file in existing)
    return _crawl(start_url, queue, seen, strict_start=False, remaining=remaining)
