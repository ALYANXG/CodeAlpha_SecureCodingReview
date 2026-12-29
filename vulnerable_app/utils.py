import base64
import pickle
import subprocess
import urllib.request
import xml.etree.ElementTree as ET


def export_audit_summary(target_folder: str) -> str:
    # Command injection via shell=True and unsanitized input.
    cmd = f"dir {target_folder}"
    proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    stdout, stderr = proc.communicate(timeout=10)
    return stdout or stderr


def load_saved_preferences(encoded_blob: str):
    # Unsafe deserialization of attacker-controlled pickle payload.
    raw = base64.b64decode(encoded_blob)
    return pickle.loads(raw)


def fetch_vendor_metadata(vendor_url: str) -> str:
    # SSRF: fetches any user-supplied URL including loopback or internal hosts.
    req = urllib.request.urlopen(vendor_url, timeout=5)
    return req.read(2048).decode("utf-8", errors="replace")


def parse_expense_xml(xml_text: str) -> dict:
    # Standard ElementTree parser without external entity protections.
    root = ET.fromstring(xml_text)
    return {
        "title": root.findtext("title", default=""),
        "amount": root.findtext("amount", default="0"),
        "category": root.findtext("category", default="General"),
    }
