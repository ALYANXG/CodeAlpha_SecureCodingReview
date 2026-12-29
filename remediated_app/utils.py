import ipaddress
import json
import os
import socket
import urllib.parse
import urllib.request
from xml.parsers import expat
import config


ALLOWED_PREF_KEYS = frozenset({"theme", "currency", "rows_per_page", "notifications"})


def export_audit_summary(subdir: str = ".") -> list[str]:
    # Pure Python directory listing scoped to an explicit allowlist. No shell execution.
    if subdir not in config.ALLOWED_EXPORT_SUBDIRS:
        raise ValueError("Requested export directory is not permitted")

    base_dir = os.path.realpath(config.EXPORT_BASE_DIR)
    target_dir = os.path.realpath(os.path.join(base_dir, subdir))
    if os.path.commonpath([base_dir, target_dir]) != base_dir:
        raise ValueError("Path escapes export boundary")

    return sorted(
        entry for entry in os.listdir(target_dir)
        if os.path.isfile(os.path.join(target_dir, entry))
    )


def load_saved_preferences(raw_json: str) -> dict:
    # Safe JSON parsing with strict key and value validation instead of pickle.
    if not isinstance(raw_json, str) or len(raw_json) > 4096:
        raise ValueError("Invalid preferences payload")
    parsed = json.loads(raw_json)
    if not isinstance(parsed, dict):
        raise ValueError("Preferences must be a JSON object")

    cleaned = {}
    for key, value in parsed.items():
        if key in ALLOWED_PREF_KEYS and isinstance(value, (str, int, bool)):
            cleaned[key] = value
    return cleaned


def _validate_public_https_url(vendor_url: str) -> str:
    parsed = urllib.parse.urlparse(vendor_url)
    if parsed.scheme != "https":
        raise ValueError("Only HTTPS URLs are permitted")
    hostname = (parsed.hostname or "").lower()
    if hostname not in config.ALLOWED_VENDOR_HOSTS:
        raise ValueError("Vendor host is not on the approved allowlist")

    # Resolve host and block loopback, private, link-local, and multicast ranges.
    addr_info = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    for _, _, _, _, sockaddr in addr_info:
        ip = ipaddress.ip_address(sockaddr[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            raise ValueError("Resolved IP address falls in a blocked range")
    return vendor_url


def fetch_vendor_metadata(vendor_url: str) -> str:
    validated_url = _validate_public_https_url(vendor_url)
    request = urllib.request.Request(validated_url, headers={"User-Agent": "NorthgatePortal/1.0"})
    # Scheme, hostname, and resolved IP ranges are validated against allowlist above.
    with urllib.request.urlopen(request, timeout=5) as resp:  # nosec B310
        return resp.read(2048).decode("utf-8", errors="replace")


def parse_expense_xml(xml_text: str) -> dict:
    # Reject DTDs and entity declarations before parsing to mitigate XXE and entity expansion.
    if len(xml_text) > 16384:
        raise ValueError("XML payload exceeds maximum allowed size")

    lowered = xml_text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError("DTD and entity declarations are prohibited")

    allowed_fields = {"title", "amount", "category"}
    data = {"title": "", "amount": "0", "category": "General"}
    state = {"current": None}

    parser = expat.ParserCreate("utf-8")

    def on_start(name, _attrs):
        state["current"] = name if name in allowed_fields else None

    def on_end(_name):
        state["current"] = None

    def on_data(chunk):
        key = state["current"]
        if key:
            data[key] = (data[key] + chunk) if key != "amount" or data[key] != "0" else chunk

    def forbid_dtd(*_args):
        raise ValueError("DTD declarations are prohibited")

    parser.StartElementHandler = on_start
    parser.EndElementHandler = on_end
    parser.CharacterDataHandler = on_data
    parser.StartDoctypeDeclHandler = forbid_dtd
    parser.EntityDeclHandler = forbid_dtd
    parser.Parse(xml_text.encode("utf-8"), True)

    return {k: v.strip() for k, v in data.items()}
