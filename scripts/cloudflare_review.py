#!/usr/bin/env python3
"""Read-only Cloudflare configuration review for the cloudflare-config-review skill."""

from __future__ import annotations

import argparse
import copy
import csv
import html
import ipaddress
import json
import os
import re
import shlex
import stat
import shutil
import socket
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


VERSION = "1.19.0"
SKILL_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV_FILE = Path.home() / ".config" / "cloudflare-config-review" / ".env"
API_ROOT = "https://api.cloudflare.com/client/v4"
CHECKLISTS = (
    "DNS.md",
    "CDN.md",
    "Origin.md",
    "WAF.md",
    "FW.md",
    "DDoS.md",
    "TLS.md",
    "Zero-Trust.md",
    "Data-Protection.md",
    "Observability.md",
)
STATUS_ORDER = {"FAIL": 5, "REVIEW REQUIRED": 4, "NOT VERIFIED": 3, "PASS": 2, "NOT APPLICABLE": 1}
CHECK_BINDINGS = {
    "tls-mode": ("TLS-02", "ORG-06"),
    "min-tls": ("TLS-04",),
    "https-redirect": ("TLS-01", "TLS-05"),
    "https-rewrites": ("TLS-06",),
    "origin-pulls": ("TLS-07", "ORG-03"),
    "bot-config": ("WAF-04", "DDOS-07"),
    "bot-custom": ("WAF-05",),
    "waf-signals": ("WAF-05",),
    "network-rules": ("FW-01", "FW-02", "FW-03", "FW-04", "FW-05", "FW-06", "FW-07", "DDOS-03", "DDOS-04", "OBS-05"),
    "access-policies": ("ZT-02", "ZT-03", "ZT-04", "ZT-05", "ZT-06", "DP-07"),
    "edge-cert": ("TLS-05",),
    "dns-inventory": ("DDOS-01",),
    "dns-proxy": ("DNS-01", "DNS-02"),
    "dns-shadowed": ("DNS-07",),
    "dnssec": ("DNS-05", "DNS-06"),
    "skip-rules": ("WAF-07", "WAF-08"),
    "health-checks": ("ORG-08", "DDOS-09", "OBS-03"),
    "access-apps": ("ZT-01", "ZT-02"),
    "access-public-overrides": ("ZT-04",),
    "access-mfa-disabled": ("ZT-03",),
    "access-broad-allow": ("ZT-04",),
    "gateway-rules": ("ZT-08",),
    "gateway-dnssec": ("ZT-08",),
    "tunnels": ("ZT-07", "ORG-01", "TLS-09"),
    "dlp-profiles": ("DP-03",),
    "casb-integrations": ("DP-05",),
    "logpush": ("OBS-04", "ZT-10", "DP-04"),
    "alerts": ("OBS-08", "DDOS-08"),
    "tls-13": ("TLS-12",),
    "protocol-http2": ("CDN-08",),
    "protocol-http3": ("CDN-09",),
    "protocol-0rtt": ("CDN-10",),
    "security-level": ("WAF-14",),
    "email-obfuscation": ("WAF-15",),
    "browser-check": ("WAF-16",),
    "ai-crawlers": ("WAF-17",),
    "hsts": ("TLS-11",),
    "account-mfa": ("ZT-11",),
    "member-mfa": ("ZT-11",),
    "managed-ruleset": ("WAF-01",),
    "owasp-ruleset": ("WAF-12",),
    "leaked-credentials": ("WAF-11",),
    "custom-log-mode": ("WAF-02",),
    "skip-broad": ("WAF-06",),
    "ratelimit-check": ("WAF-10", "DDOS-06"),
    "dns-caa": ("DNS-09",),
    "dns-private": ("DNS-02",),
    "dns-setup": ("DNS-08",),
    "origin-rules": ("ORG-04",),
    "transform-request": ("ORG-10",),
    "transform-response": ("ORG-11",),
    "logpush-zone": ("OBS-04",),
    "origin-disclosure": ("ORG-07",),
    "ddos-l7": ("DDOS-02",),
    "cache-eligibility": ("CDN-01",),
    "cache-sensitive": ("CDN-02",),
    "cache-cookies": ("CDN-02",),
    "cache-edge-ttl": ("CDN-03",),
    "cache-keys": ("CDN-04",),
    "cache-vary": ("CDN-04",),
    "cache-deception": ("CDN-05",),
    "ids-status": ("FW-08",),
    "mail-origin": ("DNS-03",),
    "origin-direct": ("ORG-02",),
    "attack-restrictions": ("WAF-03",),
    "workers-routes": ("WAF-09",),
    "dnssec-validate": ("DNS-05",),
    "dnssec-ds": ("DNS-06",),
}
CONTROL_SEVERITY = {}  # filled from the "Severity:" line of each checklist control
CACHE_SENSITIVE_RE = re.compile(r"/api|login|signin|sign-in|account|admin|auth|cart|checkout|session|profile|dashboard|billing", re.I)


def control_severity(item):
    """Severity follows the control, not the individual check. PASS and NOT APPLICABLE are always Informational."""
    if item.get("status") in {"PASS", "NOT APPLICABLE"}:
        return "Informational"
    return CONTROL_SEVERITY.get(item["control_ref"], "Medium")


PHASE_BINDINGS = {
    "http_request_firewall_managed": ("WAF-01",),
    "http_request_firewall_custom": ("WAF-02",),
    "http_ratelimit": ("WAF-10", "DDOS-06"),
}
ENDPOINTS = {
    "dns": ("zones", "/dns_records", "DNS Read"),
    "dnssec": ("zones", "/dnssec", "DNS Read"),
    "settings": ("zones", "/settings", "Zone Settings Read"),
    "pulls": ("zones", "/origin_tls_client_auth/settings", "SSL and Certificates Read"),
    "bots": ("zones", "/bot_management", "Bot Management Read"),
    "rules": ("zones", "/rulesets", "Zone Rulesets Read or product-specific ruleset read permission"),
    "network": ("accounts", "/rulesets", "Account Rulesets Read or Network Firewall Read"),
    "certs": ("zones", "/ssl/certificate_packs", "SSL and Certificates Read"),
    "health": ("zones", "/healthchecks", "Health Checks Read"),
    "access": ("accounts", "/access/apps", "Access: Apps and Policies Read"),
    "gateway": ("accounts", "/gateway/rules", "Zero Trust Read or Gateway Read"),
    "tunnels": ("accounts", "/tunnels", "Cloudflare Tunnel Read"),
    "dlp": ("accounts", "/dlp/profiles", "Zero Trust Read"),
    "casb": ("accounts", "/one/integrations", "Confirm current CASB read entitlement with Cloudflare"),
    "logs": ("accounts", "/logpush/jobs", "Endpoint documentation lists Logs Write; do not broaden a read-only token automatically"),
    "alerts": ("accounts", "/alerting/v3/policies", "Notifications Read"),
}
CONTROL_ENDPOINTS = {
    "DNS": {1: ("dns",), 2: ("dns",), 3: ("dns",), 5: ("dnssec",), 6: ("dnssec",), 7: ("dns",)},
    "CDN": {number: ("rules",) for number in range(1, 11)},
    "Origin": {1: ("tunnels",), 3: ("pulls",), 4: ("rules",), 6: ("settings",), 7: ("dns",), 8: ("health", "alerts"), 9: ("rules", "health")},
    "WAF": {number: ("rules",) for number in range(1, 18) if number != 9},
    "FW": {number: ("network", "logs") if number >= 8 else ("network",) for number in range(1, 10)},
    "DDoS": {1: ("dns", "network"), 2: ("dns", "rules"), 3: ("network",), 4: ("network", "tunnels"), 6: ("rules",), 7: ("rules",), 8: ("alerts", "logs"), 9: ("health",)},
    "TLS": {1: ("settings",), 2: ("settings",), 3: ("settings",), 4: ("settings",), 5: ("settings", "certs"), 6: ("settings",), 7: ("pulls", "settings"), 8: ("rules",), 9: ("tunnels",), 10: ("gateway",)},
    "Zero-Trust": {1: ("access", "tunnels"), 2: ("access",), 3: ("access",), 4: ("access",), 5: ("access",), 6: ("access",), 7: ("tunnels",), 8: ("gateway",), 9: ("gateway",), 10: ("logs", "alerts")},
    "Data-Protection": {1: ("dlp", "casb"), 2: ("dlp", "gateway"), 3: ("dlp", "gateway"), 4: ("logs",), 5: ("casb",), 6: ("gateway",), 7: ("access",), 8: ("casb",)},
    "Observability": {1: ("logs",), 2: ("logs",), 3: ("alerts", "health"), 4: ("logs",), 5: ("network", "alerts"), 6: ("network", "logs"), 7: ("logs",), 8: ("alerts",)},
}
CONTROL_ENDPOINTS["WAF"][4] = ("bots", "rules")
CONTROL_ENDPOINTS["WAF"][5] = ("bots", "rules")
CONTROL_ENDPOINTS["WAF"].update({14: ("settings",), 15: ("settings",), 16: ("settings",), 17: ("settings",)})
CONTROL_ENDPOINTS["CDN"].update({8: ("settings",), 9: ("settings",), 10: ("settings",)})
CONTROL_ENDPOINTS["TLS"].update({11: ("settings",), 12: ("settings",)})
CONTROL_ENDPOINTS["DNS"].update({8: ("dns",), 9: ("dns",)})
CONTROL_ENDPOINTS["Origin"].update({10: ("rules",), 11: ("rules",)})
CONTROL_ENDPOINTS["Zero-Trust"].update({11: ("access",)})


class CloudflareError(Exception):
    def __init__(self, path: str, status: int, code: str):
        super().__init__(f"Cloudflare API GET failed for {path} (HTTP {status}, code {code})")
        self.path = path
        self.status = status
        self.code = code


class CloudflareAPI:
    def __init__(self, token: str):
        self._token = token
        self.calls = 0

    def get(self, path: str, params: dict | None = None):
        if not path.startswith("/") or ".." in path or path.startswith("//"):
            raise ValueError("API path must be a relative Cloudflare API path")
        query = urlencode(params or {}, doseq=True)
        url = f"{API_ROOT}{path}" + (f"?{query}" if query else "")
        request = Request(url, headers={"Authorization": f"Bearer {self._token}", "Accept": "application/json"}, method="GET")
        self.calls += 1
        try:
            with urlopen(request, timeout=30) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            try:
                body = json.loads(error.read().decode("utf-8"))
            except Exception:
                body = {}
            codes = body.get("errors", []) if isinstance(body, dict) else []
            code = str(codes[0].get("code", "unknown")) if codes else "unknown"
            raise CloudflareError(path, error.code, code) from None
        except (URLError, TimeoutError, json.JSONDecodeError) as error:
            raise CloudflareError(path, 0, type(error).__name__) from None
        if not payload.get("success"):
            errors = payload.get("errors") or []
            code = str(errors[0].get("code", "unknown")) if errors else "unknown"
            raise CloudflareError(path, 200, code)
        return payload

    def paged(self, path: str, params: dict | None = None, per_page: int = 100):
        base = dict(params or {})
        page = 1
        values = []
        while page <= 1000:
            payload = self.get(path, {**base, "page": page, "per_page": per_page})
            values.extend(payload.get("result") or [])
            info = payload.get("result_info") or {}
            total_pages = info.get("total_pages")
            if total_pages is not None and page >= total_pages:
                break
            if not payload.get("result") or (total_pages is None and len(payload.get("result") or []) < per_page):
                break
            page += 1
        else:
            raise CloudflareError(path, 0, "pagination_limit")
        return values


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_token(env_file=None):
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
    if token:
        return token
    path = Path(env_file).expanduser() if env_file else DEFAULT_ENV_FILE
    if not env_file and not path.exists():
        path = Path.cwd() / ".env"
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise ValueError("Credential file is unavailable; configure CLOUDFLARE_API_TOKEN locally or provide --env-file PATH.") from None
    with os.fdopen(descriptor, encoding="utf-8") as handle:
        metadata = os.fstat(handle.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise ValueError("Credential file must be a regular file owned by you with owner-only permissions (chmod 600).")
        try:
            for line in handle:
                assignment = line.strip()
                if assignment.startswith("export "):
                    assignment = assignment[7:].lstrip()
                key, separator, raw_value = assignment.partition("=")
                if separator and key.strip() == "CLOUDFLARE_API_TOKEN":
                    parts = shlex.split(raw_value, comments=True, posix=True)
                    if len(parts) != 1 or not parts[0].strip():
                        raise ValueError
                    return parts[0].strip()
        except (ValueError, UnicodeError):
            raise ValueError("Invalid CLOUDFLARE_API_TOKEN assignment in credential file; use a single literal value.") from None
    raise ValueError("CLOUDFLARE_API_TOKEN is absent from the credential file.")


def select_accounts(accounts, account_ids=(), account_names=(), all_accounts=False):
    if all_accounts and (account_ids or account_names):
        raise ValueError("Use --all-accounts or selected account names/IDs, not both.")
    if not all_accounts and not (account_ids or account_names):
        raise ValueError("Select --account-id, --account-name, or explicitly authorize --all-accounts.")
    if not accounts:
        raise ValueError("No accessible accounts were returned; no scan started.")
    if all_accounts:
        return accounts
    selected = {}
    for identifier in account_ids:
        matches = [account for account in accounts if account.get("id") == identifier]
        if len(matches) != 1:
            raise ValueError("A selected account ID was not uniquely found in the accessible account list.")
        selected[identifier] = matches[0]
    for name in account_names:
        matches = [account for account in accounts if account.get("name") == name]
        if len(matches) != 1:
            raise ValueError("An account name was absent or ambiguous; select its account ID instead.")
        selected[matches[0]["id"]] = matches[0]
    return list(selected.values())


CATEGORY_PREFIX = {"DNS": "DNS", "CDN": "CDN", "Origin": "ORG", "WAF": "WAF", "FW": "FW", "DDoS": "DDOS",
                   "TLS": "TLS", "Zero-Trust": "ZT", "Data-Protection": "DP", "Observability": "OBS"}
CONTROL_RE = re.compile(r"^\s*-\s+\[[ xX]\]\s+(.+?)\s*$")
SEVERITY_RE = re.compile(r"^\s+-\s+Severity:\s*(Critical|High|Medium|Low)\s*$")
CRITERIA_RE = re.compile(r"^\s+-\s+Testing criteria:\s*(.+?)\s*$")
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def load_checklist(directory: Path):
    """Each control is a question with a Severity line and a Testing criteria line beneath it."""
    items = []
    missing = []
    CONTROL_SEVERITY.clear()
    for filename in CHECKLISTS:
        path = directory / filename
        if not path.is_file():
            missing.append(filename)
            continue
        text = path.read_text(encoding="utf-8")
        required_evidence = text.split("## Evidence to collect", 1)[-1].split("## Sources", 1)[0].strip()
        category = filename.removesuffix(".md")
        prefix = CATEGORY_PREFIX[category]
        number = 0
        current = None
        for line_number, line in enumerate(text.splitlines(), start=1):
            match = CONTROL_RE.match(line)
            if match:
                number += 1
                current = {
                    "id": f"{filename}:{line_number}",
                    "control_ref": f"{prefix}-{number:02d}",
                    "control_number": number,
                    "category": category,
                    "control": match.group(1),
                    "testing_criteria": None,
                    "_results": [],
                    "status": "NOT VERIFIED",
                    "severity": "Informational",
                    "resource": "Selected scope",
                    "evidence": "No sufficient configuration or external evidence has been collected for this control.",
                    "recommendation": "Required evidence: " + required_evidence,
                    "source_file": filename,
                }
                items.append(current)
                continue
            if current is None:
                continue
            severity = SEVERITY_RE.match(line)
            if severity:
                CONTROL_SEVERITY[current["control_ref"]] = severity.group(1)
                continue
            criteria = CRITERIA_RE.match(line)
            if criteria:
                current["testing_criteria"] = criteria.group(1)
    for item in items:
        if item["control_ref"] not in CONTROL_SEVERITY:
            raise ValueError(f"{item['control_ref']} ({item['source_file']}) has no valid Severity line")
        if not item["testing_criteria"]:
            raise ValueError(f"{item['control_ref']} ({item['source_file']}) has no Testing criteria line")
    if missing:
        raise FileNotFoundError("Missing checklist files: " + ", ".join(missing))
    return items


def add_check(report, category, check_id, control, status, severity, resource, evidence, recommendation, source=None, control_refs=None, complete=False, complete_refs=()):
    entry = {
        "id": check_id,
        "category": category,
        "control": control,
        "status": status,
        "severity": severity,
        "resource": resource,
        "evidence": evidence,
        "recommendation": recommendation,
        "source": source or "Cloudflare API read-only assessment",
        "complete": complete,
        "complete_control_refs": list(complete_refs),
    }
    report["checks"].append(entry)
    parts = check_id.split(":")
    references = control_refs if control_refs is not None else PHASE_BINDINGS.get(parts[1], ()) if parts[0] == "ruleset" and len(parts) > 1 else CHECK_BINDINGS.get(parts[0], ())
    entry["control_refs"] = list(references)
    matches = [item for item in report["checklist"] if item["control_ref"] in references]
    if matches:
        for item in matches:
            item["_results"].append({**entry, "complete": complete or item["control_ref"] in complete_refs})
    return entry


def add_gap(report, path, status, code):
    report["api_gaps"].append({"endpoint": path, "http_status": status, "api_error_code": code})


def safe_get(api, report, path, params=None, paged=False, per_page=100):
    try:
        if paged:
            return api.paged(path, params, per_page), True
        return api.get(path, params).get("result"), True
    except CloudflareError as error:
        add_gap(report, error.path, error.status, error.code)
        return None, False


def value(settings, setting):
    item = settings.get(setting)
    return item.get("value") if isinstance(item, dict) else None


def get_zone_settings(api, report, zone_id):
    path = f"/zones/{zone_id}/settings"
    raw, available = safe_get(api, report, path)
    settings = {item.get("id"): item for item in (raw or []) if isinstance(item, dict)} if isinstance(raw, list) else {}
    for setting in ("ssl", "min_tls_version", "always_use_https", "automatic_https_rewrites", "security_header"):
        if value(settings, setting) is not None:
            continue
        detail, detail_ok = safe_get(api, report, f"{path}/{setting}")
        if detail_ok and isinstance(detail, dict) and detail.get("id") == setting and detail.get("value") is not None:
            settings[setting] = detail
        elif detail_ok:
            add_gap(report, f"{path}/{setting}", 0, "missing_setting_value")
    if not available and all(value(settings, setting) is not None for setting in ("ssl", "min_tls_version", "always_use_https", "automatic_https_rewrites", "security_header")):
        report["api_gaps"][:] = [gap for gap in report["api_gaps"] if gap["endpoint"] != path]
    return settings


def get_rulesets(api, report, scope, scope_id):
    path = f"/{scope}/{scope_id}/rulesets"
    try:
        payload = api.get(path, {"per_page": 50})
        rulesets = payload.get("result") or []
        cursor = (payload.get("result_info") or {}).get("cursors", {}).get("after")
        pages = 0
        complete = True
        while cursor and pages < 100:
            payload = api.get(path, {"per_page": 50, "cursor": cursor})
            rulesets.extend(payload.get("result") or [])
            next_cursor = (payload.get("result_info") or {}).get("cursors", {}).get("after")
            if next_cursor == cursor:
                add_gap(report, path, 0, "repeated_cursor")
                complete = False
                break
            cursor = next_cursor
            pages += 1
        if cursor and pages >= 100:
            add_gap(report, path, 0, "pagination_limit")
            complete = False
        details = []
        for ruleset in rulesets:
            if ruleset.get("phase") not in {
                "http_request_cache_settings", "http_request_firewall_custom", "http_request_origin", "http_request_late_transform", "http_response_headers_transform",
                "http_request_firewall_managed", "http_ratelimit", "ddos_l7",
                "magic_transit", "magic_transit_managed", "magic_transit_ids_managed", "ddos_l4",
            }:
                continue
            ruleset_id = ruleset.get("id")
            if not ruleset_id:
                add_gap(report, path, 0, "missing_ruleset_id")
                complete = False
                continue
            try:
                detail = api.get(f"/{scope}/{scope_id}/rulesets/{ruleset_id}").get("result") or {}
                if not isinstance(detail.get("rules"), list):
                    add_gap(report, f"{path}/{ruleset_id}", 0, "missing_rules")
                    complete = False
                details.append(detail)
            except CloudflareError as error:
                add_gap(report, error.path, error.status, error.code)
                complete = False
        return details, complete
    except CloudflareError as error:
        add_gap(report, error.path, error.status, error.code)
        return [], False


def phase_rules(rulesets, phase):
    return [ruleset for ruleset in rulesets if ruleset.get("phase") == phase]


def enabled_phase_rules(rulesets, phase):
    return [rule for ruleset in phase_rules(rulesets, phase) if ruleset.get("kind") in {"zone", "root"}
            for rule in ruleset.get("rules", []) if rule.get("enabled") is True]


def run_zone(api, report, account, zone):
    account_name = account.get("name", account["id"])
    zone_name = zone.get("name", zone["id"])
    resource = f"{account_name} / {zone_name}"
    zone_id = zone["id"]

    settings = get_zone_settings(api, report, zone_id)
    if settings:
        ssl_mode = str(value(settings, "ssl") or "").lower()
        if ssl_mode:
            status = "FAIL" if ssl_mode in {"off", "flexible", "full"} else "PASS" if ssl_mode == "strict" else "REVIEW REQUIRED"
            add_check(report, "TLS", f"tls-mode:{zone_id}", "Review the zone's SSL/TLS mode", status, "High" if status == "FAIL" else "Informational", resource, f"Cloudflare reports SSL/TLS mode `{ssl_mode}`.", "Prefer Full (strict) where the origin certificate supports validation; verify compatibility before changing.", "GET /zones/{zone_id}/settings", complete_refs=("TLS-02",))
        else:
            add_check(report, "TLS", f"tls-mode:{zone_id}", "Review the zone's SSL/TLS mode", "NOT VERIFIED", "Informational", resource, "SSL/TLS mode was absent from the returned settings.", "Verify zone SSL/TLS mode and permissions.")
        min_tls = str(value(settings, "min_tls_version") or "").lower()
        if min_tls:
            status = "FAIL" if min_tls in {"1.0", "1.1"} else "PASS" if min_tls in {"1.2", "1.3"} else "REVIEW REQUIRED"
            add_check(report, "TLS", f"min-tls:{zone_id}", "Review the minimum visitor TLS version", status, "Medium" if status == "FAIL" else "Informational", resource, f"Minimum TLS version is `{min_tls}`.", "Set the minimum TLS version according to the organization's compatibility policy; check Pages/R2 hostname exceptions.", "GET /zones/{zone_id}/settings", None, True)
        https = value(settings, "always_use_https")
        add_check(report, "TLS", f"https-redirect:{zone_id}", "Zone-wide HTTPS redirect setting", "PASS" if https == "on" or https is True else "NOT VERIFIED" if https is None else "FAIL", "Informational", resource, f"Always Use HTTPS is `{https}`; selective redirects may be configured elsewhere." if https is not None else "Setting not returned.", "Review active certificates and all redirect rules; do not require zone-wide redirects when only selected paths support HTTPS.", None, None, True)
        rewrites = value(settings, "automatic_https_rewrites")
        add_check(report, "TLS", f"https-rewrites:{zone_id}", "Automatic HTTPS Rewrites setting", "PASS" if rewrites == "on" or rewrites is True else "NOT VERIFIED" if rewrites is None else "FAIL", "Informational", resource, f"Automatic HTTPS Rewrites is `{rewrites}`; this does not prove the site has no mixed content.", "Review application content and observed HTTP requests for mixed content.", None, None, True)
        security_header = value(settings, "security_header") or {}
        hsts = security_header.get("strict_transport_security", {}) if isinstance(security_header, dict) else {}
        if hsts:
            status = "PASS" if hsts.get("enabled") and (hsts.get("max_age") or 0) >= 15768000 else "FAIL"
            add_check(report, "TLS", f"hsts:{zone_id}", "HSTS configuration", status, "Informational", resource, f"HSTS enabled=`{hsts.get('enabled')}`, include_subdomains=`{hsts.get('include_subdomains')}`, max_age=`{hsts.get('max_age')}`.", "Confirm HSTS scope and preload choices are intentional for all included subdomains.", None, None, True)

    pulls, pulls_ok = safe_get(api, report, f"/zones/{zone_id}/origin_tls_client_auth/settings")
    if pulls_ok:
        enabled = pulls.get("enabled") if isinstance(pulls, dict) else None
        origin_pull_status = "PASS" if enabled is True else "FAIL" if enabled is False else "NOT VERIFIED"
        add_check(report, "TLS", f"origin-pulls:{zone_id}", "Authenticated Origin Pulls is enabled", origin_pull_status, "High" if origin_pull_status == "FAIL" else "Informational", resource, f"Zone-level authenticated origin pulls enabled={enabled}. Origin-side enforcement is not verified by this read.", "Enable Authenticated Origin Pulls with Full (strict) mode, or document the tunnel or IP allow-list that protects the origin.", "GET /zones/{zone_id}/origin_tls_client_auth/settings", None, origin_pull_status == "PASS")

    bots, bots_ok = safe_get(api, report, f"/zones/{zone_id}/bot_management")
    if bots_ok:
        fields = ("fight_mode", "enable_js", "auto_update_model", "using_latest_model", "sbfm_definitely_automated", "sbfm_likely_automated", "sbfm_verified_bots")
        observed = {key: bots[key] for key in fields if isinstance(bots, dict) and key in bots and isinstance(bots[key], (bool, str))}
        sbfm = str(observed.get("sbfm_definitely_automated", "")).lower() if observed else ""
        bot_status = "NOT VERIFIED" if not observed else "FAIL" if sbfm == "allow" else "PASS" if sbfm in {"block", "managed_challenge", "js_challenge"} else "REVIEW REQUIRED"
        add_check(report, "WAF", f"bot-config:{zone_id}", "Super Bot Fight Mode blocks or challenges definitely automated traffic", bot_status, "High" if bot_status == "FAIL" else "Informational", resource, json.dumps(observed, sort_keys=True) if observed else "Bot settings were omitted; entitlement and enforcement are unknown.", "Set definitely automated traffic to block or managed challenge unless a documented exception exists.", "GET /zones/{zone_id}/bot_management", None, bot_status == "PASS")
        add_check(report, "WAF", f"bot-custom:{zone_id}", "Bot custom rules exclude verified bots and static assets", "REVIEW REQUIRED" if observed else "NOT VERIFIED", "Informational", resource, "Custom bot rules are not evaluated by the settings read.", "Review bot custom rules for verified-bot and static-asset exclusions.", "GET /zones/{zone_id}/bot_management")

    records, records_ok = safe_get(api, report, f"/zones/{zone_id}/dns_records", {"per_page": 100}, paged=True)
    records = records or []
    if records_ok:
        proxied_ips = set()
        for record in records:
            if record.get("type") in {"A", "AAAA"} and record.get("proxied") is True:
                try:
                    proxied_ips.add(str(ipaddress.ip_address(record.get("content", ""))))
                except ValueError:
                    pass
        leaks = []
        shadowed = []
        for record in records:
            content = str(record.get("content", ""))
            record_type = record.get("type", "")
            ips = set()
            for candidate in re.findall(r"(?<![A-Fa-f0-9:.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)|[A-Fa-f0-9:]{3,}", content):
                try:
                    ips.add(str(ipaddress.ip_address(candidate)))
                except ValueError:
                    continue
            same_name_mixed = any(other.get("name") == record.get("name") and other.get("type") in {"A", "AAAA"} and other.get("proxied") is True for other in records)
            if record.get("proxied") is False and (record_type in {"A", "AAAA", "CNAME"} or record_type in {"TXT", "MX"}) and proxied_ips.intersection(ips) and not same_name_mixed:
                leaks.append(record)
            meta = record.get("meta") or {}
            if meta.get("dead_glue") or meta.get("shadowed_by"):
                shadowed.append(record)
        add_check(report, "DNS", f"dns-inventory:{zone_id}", "Inventory A, AAAA, CNAME, MX, TXT, and other records", "REVIEW REQUIRED", "Informational", resource, f"Read {len(records)} DNS records; record values are omitted from this report.", "Confirm record ownership, intended proxy status, and service purpose against the zone inventory.", "GET /zones/{zone_id}/dns_records")
        dns_only_web = [r for r in records if r.get("type") in {"A", "AAAA", "CNAME"} and not r.get("proxied")]
        proxied_web = [r for r in records if r.get("type") in {"A", "AAAA", "CNAME"} and r.get("proxied")]
        proxy_status = "FAIL" if leaks else "PASS" if not dns_only_web else "REVIEW REQUIRED"
        add_check(report, "DNS", f"dns-proxy:{zone_id}", "Confirm A, AAAA, and CNAME records serving HTTP traffic are proxied", proxy_status, "High" if leaks else "Informational", resource, f"Found {len(leaks)} DNS-only record(s) matching a proxied origin IP; {len(dns_only_web)} DNS-only A/AAAA/CNAME record(s) exist (values omitted).", "Proxy HTTP records where intended; document DNS-only exceptions such as mail or non-HTTP services.", "GET /zones/{zone_id}/dns_records", None, proxy_status == "PASS")
        add_check(report, "Origin", f"origin-disclosure:{zone_id}", "Origin IP is not disclosed through a DNS-only record", "FAIL" if leaks else "PASS", "High" if leaks else "Informational", resource, f"Found {len(leaks)} DNS-only record(s) that expose a proxied origin IP.", "Replace DNS-only records that expose the origin with proxied records, or remove them.", "GET /zones/{zone_id}/dns_records", None, not leaks)
        add_check(report, "DDoS", f"ddos-l7:{zone_id}", "In-scope HTTP traffic traverses Cloudflare", "PASS" if proxied_web else "REVIEW REQUIRED", "Informational", resource, f"{len(proxied_web)} proxied A/AAAA/CNAME record(s) found. L7 DDoS protection is always on; this result checks proxy coverage only.", "Confirm each in-scope HTTP hostname is proxied.", "GET /zones/{zone_id}/dns_records", None, bool(proxied_web))
        add_check(report, "DNS", f"dns-shadowed:{zone_id}", "Review unexpected, stale, shadowed, or duplicate records", "FAIL" if shadowed else "REVIEW REQUIRED", "Medium" if shadowed else "Informational", resource, f"Found {len(shadowed)} record(s) marked shadowed or dead glue." if shadowed else "No shadow metadata was returned for records; ownership and staleness still require context.", "Investigate shadow/dead-glue metadata and validate record purpose before cleanup.")

    dnssec, dnssec_ok = safe_get(api, report, f"/zones/{zone_id}/dnssec")
    if dnssec_ok and isinstance(dnssec, dict):
        dnssec_status = dnssec.get("status")
        status = "PASS" if dnssec_status == "active" else "FAIL" if dnssec_status in {"disabled", "pending"} else "REVIEW REQUIRED"
        add_check(report, "DNS", f"dnssec:{zone_id}", "Review whether DNSSEC is enabled for established zones", status, "Informational", resource, f"Cloudflare DNSSEC status is `{dnssec_status}`; registrar DS correctness is not verified by this API response.", "Where DNSSEC is expected, confirm the registrar DS matches Cloudflare and public validation succeeds. Treat onboarding/migration as a separate change window.", "GET /zones/{zone_id}/dnssec", None, True)
        zone_name = str(zone.get("name", "")).rstrip(".")
        if not shutil.which("dig"):
            add_check(report, "DNS", f"dnssec-validate:{zone_id}", "DNSSEC signatures validate at a public resolver", "REVIEW REQUIRED", "Informational", resource, "dig is not installed, so DNSSEC validation was not tested from DNS.", "Install dig (bind tools) and re-run, or confirm validation with dnsviz.net.", "dig @1.1.1.1 +dnssec", None, False)
        else:
            answer_raw = dig("+dnssec", zone_name, "A")
            answer = answer_raw or ""
            flags_line = next((line for line in answer.splitlines() if line.startswith(";; flags:")), "")
            flags = flags_line.split("flags:", 1)[1].split(";", 1)[0].split() if flags_line else []
            signed = "RRSIG" in answer
            validated = "ad" in flags
            dnskey_raw = dig("+short", "DNSKEY", zone_name)
            dnskey_count = len([line for line in (dnskey_raw or "").splitlines() if line.strip()])
            validate_status = "REVIEW REQUIRED" if (answer_raw is None or dnskey_raw is None) else "PASS" if (signed and validated and dnskey_count) else "FAIL"
            add_check(report, "DNS", f"dnssec-validate:{zone_id}", "DNSSEC signatures validate at a public resolver", validate_status, "High" if validate_status == "FAIL" else "Informational", resource, f"Signed answer: {signed}; validated (ad flag): {validated}; DNSKEY records: {dnskey_count}. Resolver: {DNS_RESOLVER}.", "Enable DNSSEC and publish the DS record at the registrar, then confirm the zone validates.", "dig @1.1.1.1 +dnssec", None, validate_status == "PASS")
        key_tag = dnssec.get("key_tag") if isinstance(dnssec, dict) else None
        ds_raw = dig("+short", "DS", zone_name)
        parent_keytags = {line.split()[0] for line in (ds_raw or "").splitlines() if line.strip()}
        if dnssec_status != "active":
            ds_status, ds_note = "FAIL", f"DNSSEC status is {dnssec_status}; no DS match is expected until it is active."
        elif key_tag is None:
            ds_status, ds_note = "REVIEW REQUIRED", "Cloudflare did not return a key tag, so the DS record could not be compared."
        elif ds_raw is None:
            ds_status, ds_note = "REVIEW REQUIRED", "The DS lookup got no answer from the resolver, so the registrar DS record could not be checked."
        elif not parent_keytags:
            ds_status, ds_note = "FAIL", "No DS record is published at the parent (registrar) for this zone."
        elif str(key_tag) in parent_keytags:
            ds_status, ds_note = "PASS", "The parent DS record uses the same key tag as Cloudflare."
        else:
            ds_status, ds_note = "FAIL", "The parent DS record uses a different key tag from Cloudflare. Update the registrar DS record."
        add_check(report, "DNS", f"dnssec-ds:{zone_id}", "DS record at the registrar matches Cloudflare", ds_status, "High" if ds_status == "FAIL" else "Informational", resource, ds_note + " Key values are omitted.", "Copy the DS values from DNS → Settings → DNSSEC to the registrar and confirm they match.", "dig @1.1.1.1 +short DS", None, ds_status == "PASS")

    rulesets, rulesets_ok = get_rulesets(api, report, "zones", zone_id)
    if rulesets_ok:
        for phase, category, phrase in (
            
            
            
        ):
            found = phase_rules(rulesets, phase)
            enabled = enabled_phase_rules(rulesets, phase)
            status = "REVIEW REQUIRED"
            detail = f"Found {len(found)} ruleset(s) in phase `{phase}`; {len(enabled)} enabled entry-point rule(s). Deployment coverage, execution targets, overrides, and exceptions still require validation." if found else f"No ruleset returned for phase `{phase}`; product/plan applicability must be confirmed."
            if phase == "http_request_firewall_custom":
                skipped = [(rule, ruleset) for ruleset in found for rule in ruleset.get("rules", []) if rule.get("action") == "skip"]
                if skipped:
                    status = "REVIEW REQUIRED"
                    detail += f" Found {len(skipped)} Skip rule(s); expressions and bypass targets are intentionally omitted."
            add_check(report, category, f"ruleset:{phase}:{zone_id}", phrase, status, "Informational", resource, detail, "Review ruleset deployment, rules, exceptions, feature entitlement, and representative traffic.", "GET /zones/{zone_id}/rulesets")
        managed = phase_rules(rulesets, "http_request_firewall_managed")
        for ruleset in managed:
            disabled = sum(1 for rule in ruleset.get("rules", []) if rule.get("enabled") is False)
            if disabled:
                add_check(report, "WAF", f"managed-disabled:{ruleset.get('id')}:{zone_id}", "Review enabled rules against the application's technology stack", "REVIEW REQUIRED", "Medium", resource, f"Managed ruleset has {disabled} explicitly disabled rule(s); rule details are omitted.", "Confirm disabled rules and exceptions are narrow, justified, and current.")
        custom = phase_rules(rulesets, "http_request_firewall_custom")
        custom_rules = enabled_phase_rules(rulesets, "http_request_firewall_custom")
        signals = {"attack_score": "cf.waf.score", "bot_score": "cf.bot_management.score", "exposed_credentials": "cf.waf.credential_check", "upload_scan": "cf.waf.content_scan", "mtls": "cf.tls_client_auth"}
        counts = {name: sum(field in str(rule.get("expression", "")) for rule in custom_rules) for name, field in signals.items()}
        add_check(report, "WAF", f"waf-signals:{zone_id}", "Security signal references in enabled custom rules", "REVIEW REQUIRED", "Informational", resource, json.dumps(counts, sort_keys=True) + "; field references are candidates for review, not proof of correct boolean conditions, enforcement, or endpoint coverage.", "Review conditions, actions, entitlement, verified-bot exclusions, API inventory and observed outcomes; expressions are intentionally omitted.", "GET /zones/{zone_id}/rulesets/{ruleset_id}")
        cache_rules = enabled_phase_rules(rulesets, "http_request_cache_settings")
        parameters = [rule.get("action_parameters") or {} for rule in cache_rules]
        cache_counts = {"enabled_rules": len(cache_rules), "cache_eligible": sum(item.get("cache") is True for item in parameters), "cache_bypass": sum(item.get("cache") is False for item in parameters), "edge_ttl_overrides": sum((item.get("edge_ttl") or {}).get("mode") == "override_origin" for item in parameters), "custom_keys": sum(bool(item.get("cache_key")) for item in parameters), "deception_armor": sum((item.get("cache_key") or {}).get("cache_deception_armor") is True for item in parameters)}
        add_check(report, "CDN", f"cache-settings:{zone_id}", "Cache rule action parameters", "REVIEW REQUIRED", "Informational", resource, json.dumps(cache_counts, sort_keys=True) + "; origin headers, rule matching/order, Workers and tenant isolation are not established by these counts.", "Validate cache eligibility, TTL overrides, query/header/cookie variations and bypass scope against representative authorized requests; no traffic tests were performed.", "GET /zones/{zone_id}/rulesets/{ruleset_id}")
        eligible = [rule for rule in cache_rules if (rule.get("action_parameters") or {}).get("cache") is True]
        sensitive = [rule for rule in eligible if CACHE_SENSITIVE_RE.search(str(rule.get("expression", "")))]
        overrides = cache_counts["edge_ttl_overrides"]
        custom_keys = cache_counts["custom_keys"]
        armor = cache_counts["deception_armor"]
        scope_note = f"Cache-eligible rules: {len(eligible)}; rules matching sensitive-path terms: {len(sensitive)}. Expressions are omitted from this report."
        cache_source = "GET /zones/{zone_id}/rulesets/{ruleset_id}"
        exposure = "FAIL" if sensitive else "PASS" if not eligible else "REVIEW REQUIRED"
        cache_checks = [
            ("cache-eligibility", "Cache Rules do not make sensitive paths cacheable", "FAIL" if sensitive else "PASS", scope_note, "Remove cache eligibility from authenticated, personalized, and API paths."),
            ("cache-sensitive", "Sensitive responses are not cached", "FAIL" if sensitive else "REVIEW REQUIRED", scope_note, "Honor private or no-store on sensitive paths and remove conflicting overrides."),
            ("cache-cookies", "Set-Cookie and Authorization responses are not shared", "FAIL" if sensitive else "REVIEW REQUIRED", scope_note, "Bypass cache for responses that set cookies or require authorization."),
            ("cache-edge-ttl", "Edge TTL overrides are safe", "FAIL" if overrides and sensitive else "REVIEW REQUIRED" if overrides else "PASS", f"Edge TTL overrides: {overrides}. " + scope_note, "Remove override_origin Edge TTL from private or error responses."),
            ("cache-keys", "Custom cache keys isolate users and match origin normalization", "PASS" if not custom_keys else "REVIEW REQUIRED", f"Custom cache-key rules: {custom_keys}.", "Confirm each custom key includes tenant or user variation and matches origin normalization."),
            ("cache-vary", "Vary is handled safely", "PASS" if not custom_keys else "REVIEW REQUIRED", f"Custom cache-key rules: {custom_keys}.", "Keep Vary headers explicit and low-cardinality."),
            ("cache-deception", "Cache Deception Armor is enabled where needed", "PASS" if not eligible or armor else "REVIEW REQUIRED", f"Cache Deception Armor rules: {armor}. " + scope_note, "Enable Cache Deception Armor on zones with dynamic content under static-looking paths."),
        ]
        for name, title, status, evidence, recommendation in cache_checks:
            add_check(report, "CDN", f"{name}:{zone_id}", title, status, "Informational", resource, evidence, recommendation, cache_source, None, status == "PASS")
        for ruleset in custom:
            skips = [rule for rule in ruleset.get("rules", []) if rule.get("action") == "skip" and rule.get("enabled", True)]
            if skips:
                add_check(report, "WAF", f"skip-rules:{ruleset.get('id')}:{zone_id}", "For every Skip rule, identify exactly which later products/phases it bypasses", "REVIEW REQUIRED", "Medium", resource, f"Found {len(skips)} enabled Skip rule(s); match expressions and configuration values are omitted.", "Inspect each Skip rule in Cloudflare, identify skipped phases/features, and confirm the match is narrowly justified.")

    certs, certs_ok = safe_get(api, report, f"/zones/{zone_id}/ssl/certificate_packs", {"status": "active"}, paged=True)
    if certs_ok:
        active = [cert for cert in (certs or []) if cert.get("status") == "active"]
        add_check(report, "TLS", f"edge-cert:{zone_id}", "Verify an active edge certificate exists before enforcing HTTPS", "PASS" if active else "FAIL", "High" if not active else "Informational", resource, f"Found {len(active)} active certificate pack(s).", "Issue or activate certificate coverage for the required hostnames before forcing HTTPS.", "GET /zones/{zone_id}/ssl/certificate_packs", None, True)

    healthchecks, health_ok = safe_get(api, report, f"/zones/{zone_id}/healthchecks", {"per_page": 100}, paged=True)
    if health_ok:
        checks = healthchecks or []
        bad = [item for item in checks if item.get("status") == "unhealthy" or item.get("suspended")]
        insecure = [item for item in checks if item.get("type") == "HTTPS" and (item.get("http_config") or {}).get("allow_insecure")]
        health_status = "FAIL" if (not checks or bad) else "PASS"
        add_check(report, "Origin", f"health-checks:{zone_id}", "Active health checks run for critical origins", health_status, "High" if health_status == "FAIL" else "Informational", resource, f"Found {len(checks)} health check(s); {len(bad)} unhealthy or suspended. Origin 5xx alerting is checked separately.", "Create an active health check for each critical origin and resolve any unhealthy checks. If an origin is not critical, record that decision with an attestation.", "GET /zones/{zone_id}/healthchecks", None, health_status == "PASS")
        if insecure:
            add_check(report, "Origin", f"health-check-tls:{zone_id}", "Check that origin TLS is encrypted and certificate validation is required", "REVIEW REQUIRED", "Medium", resource, f"{len(insecure)} HTTPS health check(s) have certificate validation disabled; hostnames are omitted.", "Validate certificates for HTTPS health checks unless an approved exception exists.")
    run_zone_extras(api, report, zone, resource, settings, records, records_ok, rulesets, rulesets_ok)


OWASP_RULESET_ID = "4814384a9e5d4991b9815dcfc25d2f1f"


def _bool_check(report, category, name, zone_id, resource, title, passed, evidence, recommendation, source, severity="High"):
    add_check(report, category, f"{name}:{zone_id}", title, "PASS" if passed else "FAIL", "Informational" if passed else severity, resource, evidence, recommendation, source, None, True)


def _setting_check(report, category, name, zone_id, resource, settings, key, title, pass_values, fail_values, recommendation):
    raw = value(settings, key) if settings else None
    source = f"GET /zones/{zone_id}/settings"
    if raw is None:
        add_check(report, category, f"{name}:{zone_id}", title, "REVIEW REQUIRED", "Informational", resource, f"Setting `{key}` is not returned by the API for this zone. Confirm it in the Cloudflare dashboard; if it is shown there, the API key name needs updating.", recommendation, source)
        return
    text = str(raw).lower()
    status = "PASS" if text in pass_values else "FAIL" if text in fail_values else "REVIEW REQUIRED"
    add_check(report, category, f"{name}:{zone_id}", title, status, "Medium" if status == "FAIL" else "Informational", resource, f"Setting `{key}` is `{raw}`.", recommendation, source, None, status == "PASS")


PROBE_ORIGIN = False


DNS_RESOLVER = "1.1.1.1"


def dig(*args):
    """Run dig against a public resolver. Returns stdout, or None when dig is missing or fails."""
    if not shutil.which("dig"):
        return None
    try:
        result = subprocess.run(["dig", f"@{DNS_RESOLVER}", *args], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def probe_direct(ip, host):
    """Request the hostname straight at the IP with curl. Returns the HTTP code, or 000 when nothing answers."""
    target = f"[{ip}]" if ":" in ip else ip
    try:
        result = subprocess.run(["curl", "-sk", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "--resolve", f"{host}:443:{target}", f"https://{host}/"], capture_output=True, text=True, timeout=20)
        return result.stdout.strip() or "000"
    except (OSError, subprocess.TimeoutExpired):
        return "000"


def resolve_host(name):
    """Resolve a hostname with the system resolver (the same public DNS answers dig returns). None means no answer."""
    try:
        return {info[4][0] for info in socket.getaddrinfo(name, None)}
    except OSError:
        return None


def run_zone_extras(api, report, zone, resource, settings, records, records_ok, rulesets, rulesets_ok):
    zone_id = zone["id"]
    # Setting keys are Cloudflare zone setting IDs. Confirm each key in the zone settings output before relying on it.
    setting_checks = (
        ("CDN", "protocol-http2", "http2", "HTTP/2 is enabled", {"on"}, {"off"}, "Enable HTTP/2 for the domain."),
        ("CDN", "protocol-http3", "http3", "HTTP/3 (with QUIC) is enabled", {"on"}, {"off"}, "Enable HTTP/3 for the domain."),
        ("CDN", "protocol-0rtt", "0rtt", "0-RTT Connection Resumption is enabled", {"on"}, {"off"}, "Enable 0-RTT Connection Resumption for the domain."),
        ("TLS", "tls-13", "tls_1_3", "TLS 1.3 is enabled", {"on", "zrt"}, {"off"}, "Enable TLS 1.3 for the domain."),
        ("WAF", "security-level", "security_level", "Security Level is medium or higher", {"medium", "high", "under_attack"}, {"off", "essentially_off", "low"}, "Set Security Level to medium or higher."),
        ("WAF", "email-obfuscation", "email_obfuscation", "Email Address Obfuscation is enabled", {"on"}, {"off"}, "Enable Email Address Obfuscation for the domain."),
        ("WAF", "browser-check", "browser_check", "Browser Integrity Check is enabled", {"on"}, {"off"}, "Enable Browser Integrity Check for the domain."),
        ("WAF", "ai-crawlers", "ai_bots_protection", "AI crawlers are blocked", {"block"}, {"disabled", "off"}, "Enable the block AI scrapers and crawlers setting."),
    )
    for category, name, key, title, pass_values, fail_values, recommendation in setting_checks:
        _setting_check(report, category, name, zone_id, resource, settings, key, title, pass_values, fail_values, recommendation)

    if rulesets_ok:
        custom = enabled_phase_rules(rulesets, "http_request_firewall_custom")
        managed = enabled_phase_rules(rulesets, "http_request_firewall_managed")
        owasp = [rule for rule in managed if (rule.get("action_parameters") or {}).get("id") == OWASP_RULESET_ID]
        leaked = any("cf.waf.credential_check" in str(rule.get("expression", "")) for rule in custom)
        log_rules = [rule for rule in custom if rule.get("action") == "log"]
        skips = [rule for rule in custom if rule.get("action") == "skip"]
        broad = [rule for rule in skips if "http.host" not in str(rule.get("expression", "")) or 'http.host eq ""' in str(rule.get("expression", ""))]
        ratelimits = enabled_phase_rules(rulesets, "http_ratelimit")
        case_sensitive = [rule for rule in ratelimits if re.search(r"http\.request\.uri(\.path)?\s+contains", str(rule.get("expression", ""))) and "lower(" not in str(rule.get("expression", ""))]
        request_transforms = enabled_phase_rules(rulesets, "http_request_late_transform")
        response_transforms = enabled_phase_rules(rulesets, "http_response_headers_transform")
        origin_overrides = [rule for rule in enabled_phase_rules(rulesets, "http_request_origin") if (rule.get("action_parameters") or {}).get("host_header") or (rule.get("action_parameters") or {}).get("origin")]

        _bool_check(report, "WAF", "managed-ruleset", zone_id, resource, "Cloudflare Managed Ruleset is enabled", bool(managed), f"{len(managed)} enabled managed ruleset entry point(s).", "Enable the Cloudflare Managed Ruleset on the domain.", "GET /zones/{zone_id}/rulesets")
        _bool_check(report, "WAF", "owasp-ruleset", zone_id, resource, "OWASP Core Ruleset is enabled", bool(owasp), f"{len(owasp)} enabled OWASP Core Ruleset entry point(s).", "Enable the OWASP Core Ruleset on the domain.", "GET /zones/{zone_id}/rulesets")
        restrict_rules = [rule for rule in custom if rule.get("action") in {"block", "managed_challenge", "js_challenge"} and re.search(r"http\.host|http\.request\.uri|cf\.waf\.score", str(rule.get("expression", "")))]
        restrict_title = "Sensitive hosts and paths are restricted by block or challenge rules (optional)"
        if restrict_rules:
            add_check(report, "WAF", f"attack-restrictions:{zone_id}", restrict_title, "PASS", "Informational", resource, f"{len(restrict_rules)} enabled block or challenge rule(s) match on host, path, or Attack Score; expressions are omitted. This control is optional.", "Optional: keep host, path, or Attack Score block rules for sensitive routes under review.", "GET /zones/{zone_id}/rulesets", None, True)
        else:
            add_check(report, "WAF", f"attack-restrictions:{zone_id}", restrict_title, "NOT APPLICABLE", "Informational", resource, "No host, path, or Attack Score block or challenge rule is configured. This control is optional.", "Optional: add host, path, or Attack Score block rules for sensitive routes if they need extra restriction.", "GET /zones/{zone_id}/rulesets", None, True)
        _bool_check(report, "WAF", "leaked-credentials", zone_id, resource, "Leaked credentials detection is enabled", leaked, "A enabled custom rule references cf.waf.credential_check." if leaked else "No enabled custom rule references cf.waf.credential_check.", "Enable leaked credentials detection and apply it to login routes.", "GET /zones/{zone_id}/rulesets")
        _bool_check(report, "WAF", "custom-log-mode", zone_id, resource, "Custom rules that should block are in block mode", not log_rules, f"{len(log_rules)} enabled custom rule(s) use the log action; expressions are omitted.", "Change intended-block custom rules from log to block or challenge after testing.", "GET /zones/{zone_id}/rulesets")
        _bool_check(report, "WAF", "skip-broad", zone_id, resource, "Skip rules are limited to a specific host and path", not broad, f"{len(broad)} enabled Skip rule(s) lack a host restriction or use an empty host match; expressions are omitted.", "Restrict each Skip rule to a specific host and path.", "GET /zones/{zone_id}/rulesets")
        _bool_check(report, "WAF", "ratelimit-check", zone_id, resource, "Rate limiting covers sensitive paths", bool(ratelimits) and not case_sensitive, f"{len(ratelimits)} enabled rate limit rule(s); {len(case_sensitive)} use case-sensitive path matching.", "Create rate limit rules for login, API, and sensitive paths, and use lower() for path matching.", "GET /zones/{zone_id}/rulesets")
        _bool_check(report, "Origin", "transform-request", zone_id, resource, "Request header Transform Rule removes sensitive data before the origin", bool(request_transforms), f"{len(request_transforms)} enabled request header Transform Rule(s).", "Add a request header Transform Rule that removes internal, debug, and credential-bearing headers.", "GET /zones/{zone_id}/rulesets")
        _bool_check(report, "Origin", "transform-response", zone_id, resource, "Response header Transform Rule removes sensitive data before users", bool(response_transforms), f"{len(response_transforms)} enabled response header Transform Rule(s).", "Add a response header Transform Rule that removes Server, X-Powered-By, and internal headers.", "GET /zones/{zone_id}/rulesets")
        _bool_check(report, "Origin", "origin-rules", zone_id, resource, "Origin Rules do not override Host or origin", not origin_overrides, f"{len(origin_overrides)} enabled Origin Rule(s) override Host or origin; expressions are omitted.", "Remove undocumented Origin Rules that override Host or origin, or document and approve each one.", "GET /zones/{zone_id}/rulesets")

    if records_ok:
        caa = [record for record in records if record.get("type") == "CAA"]
        _bool_check(report, "DNS", "dns-caa", zone_id, resource, "CAA records restrict certificate issuance", bool(caa), f"{len(caa)} CAA record(s) found.", "Add CAA records that allow only the certificate authorities in use.", "GET /zones/{zone_id}/dns_records", "Medium")
        private = []
        for record in records:
            content = str(record.get("content", ""))
            if record.get("type") in {"A", "AAAA"}:
                candidates = [content]
            elif record.get("type") in {"TXT", "MX"}:
                candidates = re.findall(r"(?:\d{1,3}\.){3}\d{1,3}", content)
            else:
                continue
            for candidate in candidates:
                try:
                    if ipaddress.ip_address(candidate).is_private:
                        private.append(record)
                        break
                except ValueError:
                    continue
        _bool_check(report, "DNS", "dns-private", zone_id, resource, "Public DNS does not list private addresses", not private, f"{len(private)} record(s) contain a private or loopback address; values are omitted.", "Remove private addresses from public DNS, or move them to a private zone.", "GET /zones/{zone_id}/dns_records")
        socket.setdefaulttimeout(5)
        mx_hosts = sorted({str(r.get("content", "")).rstrip(".").lower() for r in records if r.get("type") == "MX" and r.get("content")})
        if not mx_hosts:
            add_check(report, "DNS", f"mail-origin:{zone_id}", "Mail servers do not share the web origin IP", "NOT APPLICABLE", "Informational", resource, "No MX records were found, so there is no mail server to compare.", "No action unless mail is added later.", "GET /zones/{zone_id}/dns_records", None, True)
        else:
            mail_ips = {host: resolve_host(host) for host in mx_hosts}
            origin_ips = {str(r.get("content")) for r in records if r.get("type") in {"A", "AAAA"} and not r.get("proxied") and str(r.get("name", "")).rstrip(".").lower() not in mx_hosts}
            unresolved = [host for host, ips in mail_ips.items() if not ips]
            shared = {ip for ips in mail_ips.values() if ips for ip in ips} & origin_ips
            if unresolved:
                mail_status = "REVIEW REQUIRED"
            elif not origin_ips:
                mail_status = "REVIEW REQUIRED"
            else:
                mail_status = "FAIL" if shared else "PASS"
            add_check(report, "DNS", f"mail-origin:{zone_id}", "Mail servers do not share the web origin IP", mail_status, "High" if mail_status == "FAIL" else "Informational", resource, f"{len(mx_hosts)} MX host(s); {len(unresolved)} did not resolve; {len(origin_ips)} DNS-only web IP(s) identified; {len(shared)} shared between mail and web. IP values are omitted.", "Move mail to a separate host or provider so mail DNS does not expose the web origin.", "GET /zones/{zone_id}/dns_records", None, mail_status == "PASS")

    workers_routes, workers_ok = safe_get(api, report, f"/zones/{zone_id}/workers/routes")
    if workers_ok:
        routes = workers_routes or []
        if routes:
            add_check(report, "WAF", f"workers-routes:{zone_id}", "Workers same-zone subrequests are reviewed", "REVIEW REQUIRED", "Informational", resource, f"{len(routes)} Worker route(s) are attached to this domain. Code review is needed to check same-zone fetch() calls.", "Review each Worker for fetch() calls to this domain, and record the compensating controls.", "GET /zones/{zone_id}/workers/routes", None, False)
        else:
            add_check(report, "WAF", f"workers-routes:{zone_id}", "Workers same-zone subrequests are reviewed", "NOT APPLICABLE", "Informational", resource, "No Worker routes are attached to this domain, so same-zone subrequests cannot occur from Workers here.", "No action unless a Worker route is added to this domain.", "GET /zones/{zone_id}/workers/routes", None, True)
    zone_type = str(zone.get("type") or "").lower()
    if zone_type:
        add_check(report, "DNS", f"dns-setup:{zone_id}", "Zone uses full setup, not partial (CNAME) setup", "PASS" if zone_type == "full" else "FAIL", "Informational" if zone_type == "full" else "Medium", resource, f"Zone type is `{zone_type}`.", "Move DNS to Cloudflare (full setup), or confirm each host is proxied explicitly.", "GET /zones", None, True)

    if PROBE_ORIGIN and records_ok:
        origin_candidates = sorted({str(r.get("content")) for r in records if r.get("type") in {"A", "AAAA"} and not r.get("proxied")})[:5]
        hostnames = sorted({str(r.get("name", "")).rstrip(".") for r in records if r.get("type") in {"A", "AAAA", "CNAME"} and r.get("proxied") and r.get("name")})[:5] or [zone["name"]]
        if not shutil.which("curl"):
            origin_status, answered = "REVIEW REQUIRED", 0
            origin_note = "curl is not installed on the machine running the scan."
        elif not origin_candidates:
            origin_status, answered = "REVIEW REQUIRED", 0
            origin_note = "No DNS-only web IP is visible, so the origin cannot be tested from DNS."
        else:
            codes = [probe_direct(ip, host) for ip in origin_candidates for host in hostnames]
            answered = sum(1 for code in codes if code != "000")
            if any(code not in {"000", "403"} for code in codes):
                origin_status = "FAIL"
            elif "403" in codes:
                origin_status = "REVIEW REQUIRED"
            else:
                origin_status = "PASS"
            origin_note = f"Tested {len(origin_candidates)} origin IP(s) against {len(hostnames)} hostname(s) from the scanning machine; {answered} request(s) received a response. IP values are omitted. A 403 needs review because it may come from the origin firewall."
        add_check(report, "Origin", f"origin-direct:{zone_id}", "Origin accepts only Cloudflare traffic", origin_status, "Critical" if origin_status == "FAIL" else "Informational", resource, origin_note, "Restrict the origin firewall to Cloudflare IP ranges or a tunnel, and refuse direct requests to the origin.", "curl --resolve against DNS-only origin IPs", None, origin_status == "PASS")
    jobs, jobs_ok = safe_get(api, report, f"/zones/{zone_id}/logpush/jobs")
    if jobs_ok:
        http_jobs = [job for job in (jobs or []) if job.get("enabled") and job.get("dataset") == "http_requests"]
        add_check(report, "Observability", f"logpush-zone:{zone_id}", "Logpush is enabled for the domain", "PASS" if http_jobs else "REVIEW REQUIRED", "Informational", resource, f"{len(http_jobs)} enabled zone Logpush job(s) export http_requests.", "Create an enabled http_requests Logpush job for this domain, or confirm an account job covers it.", "GET /zones/{zone_id}/logpush/jobs", None, bool(http_jobs))



def run_account(api, report, account):
    account_id = account["id"]
    account_name = account.get("name", account_id)
    if "settings" in account and "enforce_twofactor" in account["settings"]:
        enforced = account["settings"]["enforce_twofactor"]
        add_check(report, "Zero-Trust", f"account-mfa:{account_id}", "Account-member two-factor enforcement (not Access MFA)", "PASS" if enforced is True else "FAIL" if enforced is False else "NOT VERIFIED", "High" if enforced is False else "Informational", account_name, f"Account-level two-factor enforcement is `{enforced}`.", "Enforce account-wide 2FA where required by the organization's identity policy; separately verify Access and IdP MFA.", "GET /accounts", None, True)
    members, members_ok = safe_get(api, report, f"/accounts/{account_id}/members", {"per_page": 50}, paged=True, per_page=50)
    if members_ok:
        accepted = [member for member in (members or []) if member.get("status") == "accepted"]
        missing_2fa = [member for member in accepted if (member.get("user") or {}).get("two_factor_authentication_enabled") is False]
        if missing_2fa:
            add_check(report, "Zero-Trust", f"member-mfa:{account_id}", "Verify Access policies use the intended identity provider, MFA requirements", "FAIL", "High", account_name, f"{len(missing_2fa)} accepted account member(s) have 2FA disabled; identities are not disclosed.", "Require members to enable 2FA and enforce it at the account level.", "GET /accounts/{account_id}/members")
        elif accepted:
            known = sum((member.get("user") or {}).get("two_factor_authentication_enabled") is True for member in accepted)
            add_check(report, "Zero-Trust", f"member-mfa:{account_id}", "Account-member 2FA enrollment (not Access MFA)", "PASS" if known == len(accepted) else "NOT VERIFIED", "Informational", account_name, f"{known} of {len(accepted)} accepted account member(s) explicitly report 2FA enabled; remaining fields are unknown.", "Continue enforcing member 2FA; obtain omitted enrollment evidence separately.", "GET /accounts/{account_id}/members", None, True)

    rulesets, rulesets_ok = get_rulesets(api, report, "accounts", account_id)
    if rulesets_ok:
        counts = {phase: len(enabled_phase_rules(rulesets, phase)) for phase in ("magic_transit", "magic_transit_managed", "magic_transit_ids_managed", "ddos_l4", "http_request_firewall_managed", "http_request_firewall_custom")}
        ids_enabled = counts.get("magic_transit_ids_managed", 0) > 0
        if ids_enabled:
            add_check(report, "FW", f"ids-status:{account_id}", "IDS detections are exported via Logpush", "REVIEW REQUIRED", "Informational", account_name, "IDS managed ruleset is enabled. Detection export is confirmed through the Logpush check.", "Confirm Logpush export of IDS detections.", "GET /accounts/{account_id}/rulesets", None, False)
        else:
            add_check(report, "FW", f"ids-status:{account_id}", "IDS detections are exported via Logpush", "NOT APPLICABLE", "Informational", account_name, "IDS managed ruleset is not enabled on this account.", "Enable IDS only if the account is entitled and needs it; otherwise record the applicability decision.", "GET /accounts/{account_id}/rulesets", None, True)
        mt_entry_points = sum(counts[p] for p in ("magic_transit", "magic_transit_managed", "magic_transit_ids_managed", "ddos_l4"))
        if mt_entry_points == 0:
            add_check(report, "FW", f"network-rules:{account_id}", "Account network firewall and inherited WAF entry points", "NOT APPLICABLE", "Informational", account_name, "No enabled Magic Transit or Network Firewall entry points were returned, so these controls are treated as not applicable to this account. Spectrum TCP/UDP applications are not evaluated by this check.", "If Magic Transit or Cloudflare WAN is in use, grant rulesets read access and re-run; otherwise record the applicability decision.", "GET /accounts/{account_id}/rulesets", None, True)
        else:
            add_check(report, "FW", f"network-rules:{account_id}", "Account network firewall and inherited WAF entry points", "REVIEW REQUIRED", "Informational", account_name, json.dumps(counts, sort_keys=True) + "; enabled entry-point rule counts do not prove entitlement, routes, IPv6 coverage or managed-rule enforcement.", "Review protected networks, execute targets, rules/categories, ordering, list governance and telemetry. Empty inventory requires an applicability decision, not an automatic pass.", "GET /accounts/{account_id}/rulesets")

    apps, apps_ok = safe_get(api, report, f"/accounts/{account_id}/access/apps", {"per_page": 100}, paged=True)
    if apps_ok:
        apps = apps or []
        public_overrides = []
        mfa_disabled = []
        broad_allow = []
        for app in apps:
            app_id = app.get("id", "unknown")
            for destination in app.get("destinations", []) or []:
                for override in destination.get("overrides", []) or []:
                    if override.get("behavior") == "public":
                        public_overrides.append(app_id)
            policies, policies_ok = safe_get(api, report, f"/accounts/{account_id}/access/apps/{app_id}/policies", paged=True)
            policies = policies or []
            decisions = Counter(policy.get("decision", "unknown") for policy in policies)
            add_check(report, "Zero-Trust", f"access-policies:{account_id}:{app_id}", "Access application policy coverage", "REVIEW REQUIRED" if policies_ok and policies else "NOT VERIFIED", "Informational", f"{account_name} / application {app_id}", f"Read {len(policies)} policies: allow={decisions['allow']}, deny={decisions['deny']}, bypass={decisions['bypass']}, service_auth={decisions['non_identity']}. Identity selectors and paths are omitted.", "Validate identity/MFA/device requirements, session duration, precedence and service-token restrictions against the application inventory; policy presence alone does not prove these requirements.", "GET /accounts/{account_id}/access/apps/{app_id}/policies")
            if (app.get("mfa_config") or {}).get("mfa_disabled") is True or any((policy.get("mfa_config") or {}).get("mfa_disabled") is True for policy in policies):
                mfa_disabled.append(app_id)
            for policy in policies:
                if policy.get("decision") == "allow" and any("everyone" in rule for rule in (policy.get("include") or [])):
                    broad_allow.append(app_id)
        add_check(report, "Zero-Trust", f"access-apps:{account_id}", "Confirm private applications are covered by Access policies", "REVIEW REQUIRED", "Informational", account_name, f"Enumerated {len(apps)} Access applications; API inventory cannot prove that all private resources were discovered.", "Compare Access applications and destinations with the private-resource inventory.", "GET /accounts/{account_id}/access/apps")
        if public_overrides:
            add_check(report, "Zero-Trust", f"access-public-overrides:{account_id}", "Review policy ordering and exceptions for unintended broad access or bypasses", "REVIEW REQUIRED", "High", account_name, f"Found public path overrides on {len(set(public_overrides))} Access application(s); paths/app IDs are omitted.", "Confirm each public override is explicitly approved and does not expose a private path.")
        if mfa_disabled:
            add_check(report, "Zero-Trust", f"access-mfa-disabled:{account_id}", "Verify Access policies use the intended identity provider, MFA requirements", "REVIEW REQUIRED", "High", account_name, f"MFA is explicitly disabled on {len(set(mfa_disabled))} Access application(s) or policy configurations.", "Confirm any MFA exception is scoped and approved; otherwise require MFA.")
        if broad_allow:
            add_check(report, "Zero-Trust", f"access-broad-allow:{account_id}", "Review policy ordering and exceptions for unintended broad access or bypasses", "REVIEW REQUIRED", "High", account_name, f"Found {len(set(broad_allow))} Access application(s) with an Allow policy including Everyone; IDs and policy expressions are omitted.", "Review whether public access is intended. For private resources, replace broad include conditions with approved identity/group conditions.")
    gateway, gateway_ok = safe_get(api, report, f"/accounts/{account_id}/gateway/rules", {"per_page": 100}, paged=True)
    if gateway_ok:
        gateway = gateway or []
        disabled = [rule for rule in gateway if not rule.get("enabled")]
        weak_dns = [rule for rule in gateway if rule.get("enabled") and rule.get("rule_settings", {}).get("insecure_disable_dnssec_validation") is True]
        gateway_enabled = [rule for rule in gateway if rule.get("enabled")]
        gateway_status = "FAIL" if (weak_dns or not gateway_enabled) else "PASS"
        add_check(report, "Zero-Trust", f"gateway-rules:{account_id}", "Gateway policies are enabled and do not disable DNSSEC validation", gateway_status, "High" if gateway_status == "FAIL" else "Informational", account_name, f"{len(gateway_enabled)} enabled and {len(disabled)} disabled Gateway rule(s) out of {len(gateway)}; {len(weak_dns)} enabled rule(s) disable DNSSEC validation. Rule expressions are omitted.", "Enable at least one Gateway policy for internet and DNS filtering, and remove any rule that disables DNSSEC validation.", "GET /accounts/{account_id}/gateway/rules", None, gateway_status == "PASS")
        if disabled:
            add_check(report, "Zero-Trust", f"gateway-disabled:{account_id}", "Review Gateway/Secure Web Gateway policies for intended Internet and private traffic", "REVIEW REQUIRED", "Medium", account_name, f"Found {len(disabled)} disabled Gateway rule(s); names and expressions are omitted.", "Confirm disabled rules are intentional and do not leave required traffic unfiltered.")
        if weak_dns:
            add_check(report, "Zero-Trust", f"gateway-dnssec:{account_id}", "Review Gateway/Secure Web Gateway policies for intended Internet and private traffic", "FAIL", "High", account_name, f"Found {len(weak_dns)} Gateway DNS rule(s) explicitly disabling DNSSEC validation.", "Re-enable DNSSEC validation unless a documented, time-bound compatibility exception applies.")
    tunnels, tunnels_ok = safe_get(api, report, f"/accounts/{account_id}/tunnels", {"is_deleted": "false", "per_page": 100}, paged=True)
    if tunnels_ok:
        degraded = [tunnel for tunnel in (tunnels or []) if tunnel.get("status") in {"down", "degraded"}]
        add_check(report, "Zero-Trust", f"tunnels:{account_id}", "Confirm tunnels and access routes cover the intended resources", "FAIL" if degraded else "REVIEW REQUIRED", "High" if degraded else "Informational", account_name, f"Enumerated {len(tunnels or [])} tunnels; {len(degraded)} report down/degraded status." , "Confirm each tunnel's owner, service dependency, route coverage, and expected health.", "GET /accounts/{account_id}/tunnels")
    profiles, profiles_ok = safe_get(api, report, f"/accounts/{account_id}/dlp/profiles")
    if profiles_ok:
        active_profiles = [profile for profile in (profiles or []) if profile.get("type") != "custom" or any(entry.get("enabled") for entry in profile.get("entries", []) or [])]
        add_check(report, "Data-Protection", f"dlp-profiles:{account_id}", "Confirm DLP profiles detect the organization's relevant data", "REVIEW REQUIRED", "Informational", account_name, f"Enumerated {len(profiles or [])} DLP profile(s); profile names, regexes, exact data, and word-list values are omitted.", "Validate profile coverage against required sensitive-data classes and confirm they are bound to applicable Gateway policies.", "GET /accounts/{account_id}/dlp/profiles")
    integrations = []
    integrations_ok = True
    page = 1
    while integrations_ok and page <= 1000:
        try:
            integration_payload = api.get(f"/accounts/{account_id}/one/integrations", {"page": page, "page_size": 100})
            page_items = integration_payload.get("result") or []
            integrations.extend(page_items)
            info = integration_payload.get("result_info") or {}
            total_count = info.get("total_count")
            if not page_items or (total_count is not None and len(integrations) >= total_count) or len(page_items) < 100:
                break
            page += 1
        except CloudflareError as error:
            add_gap(report, error.path, error.status, error.code)
            integrations_ok = False
    if page > 1000:
        add_gap(report, f"/accounts/{account_id}/one/integrations", 0, "pagination_limit")
        integrations_ok = False
    if integrations_ok:
        inactive = [item for item in integrations if item.get("status", "").lower() in {"offline", "unhealthy"} or item.get("is_paused")]
        add_check(report, "Data-Protection", f"casb-integrations:{account_id}", "Where SaaS data-at-rest review is in scope", "REVIEW REQUIRED" if not integrations else "PASS" if not inactive else "FAIL", "Medium" if inactive else "Informational", account_name, f"Enumerated {len(integrations)} CASB integration(s); {len(inactive)} are offline, unhealthy, or paused. Integration credentials/config are omitted.", "Confirm SaaS coverage and enabled CASB use cases. Restore or document inactive integrations.", "GET /accounts/{account_id}/one/integrations")
    jobs, jobs_ok = safe_get(api, report, f"/accounts/{account_id}/logpush/jobs")
    if jobs_ok:
        jobs = jobs or []
        failing = [job for job in jobs if job.get("enabled") is False or job.get("error_message") or job.get("last_error")]
        add_check(report, "Observability", f"logpush:{account_id}", "Export relevant product logs to the organization's SIEM or monitoring system", "REVIEW REQUIRED" if not jobs else "FAIL" if failing else "PASS", "Medium" if failing else "Informational", account_name, f"Enumerated {len(jobs)} Logpush jobs; {len(failing)} are disabled or have recorded errors. Destination configuration is omitted.", "Confirm needed datasets are exported, destinations are reachable, and ownership/retention meet requirements.", "GET /accounts/{account_id}/logpush/jobs")
    alerts, alerts_ok = safe_get(api, report, f"/accounts/{account_id}/alerting/v3/policies")
    if alerts_ok:
        alerts = alerts or []
        enabled = [item for item in alerts if item.get("enabled")]
        alert_status = "FAIL" if not enabled else "PASS"
        add_check(report, "Observability", f"alerts:{account_id}", "Notification policies for security and configuration events are enabled", alert_status, "High" if alert_status == "FAIL" else "Informational", account_name, f"Enumerated {len(alerts)} notification policies, {len(enabled)} enabled; recipient details are omitted.", "Enable notification policies for security and configuration events, and confirm each has a named owner.", "GET /accounts/{account_id}/alerting/v3/policies", None, alert_status == "PASS")


def finalize_checklist(items, report=None):
    for item in items:
        results = item.pop("_results", [])
        reasons = []
        if report is not None:
            for key in CONTROL_ENDPOINTS.get(item["category"], {}).get(item["control_number"], ()):
                scope, suffix, permission = ENDPOINTS[key]
                gaps = [gap for gap in report["api_gaps"] if (gap["endpoint"].startswith(f"/{scope}/") and ("/" + gap["endpoint"].split("/", 3)[-1] == suffix or ("/" + gap["endpoint"].split("/", 3)[-1]).startswith(suffix + "/"))) or (scope == "zones" and gap["endpoint"] == "/zones")]
                for gap in gaps:
                    if gap.get("api_error_code") == "missing_setting_value":
                        continue
                    required = "Zone Read and authorized zone-resource scope" if gap["endpoint"] == "/zones" else permission
                    reasons.append(f"GET {gap['endpoint']}: HTTP {gap['http_status']}, API code {gap['api_error_code']}. Required access: {required}.")
                if scope == "zones" and (not report.get("zones") or report.get("zone_discovery_gaps")):
                    reasons.append("Zone inventory is unavailable or returned no visible zones for one or more accounts; zone-level coverage is incomplete. Confirm Zone Read permission and token zone-resource scope, or confirm those accounts truly have no zones.")
        if not results:
            missing = "No automated evaluator produced sufficient evidence for " + item["control_ref"] + ". " + item["recommendation"]
            item["evidence"] = " | ".join(dict.fromkeys(reasons + [missing]))
            item["status"] = "NOT VERIFIED" if reasons else "REVIEW REQUIRED"
            item["severity"] = control_severity(item)
            continue
        statuses = {result["status"] for result in results}
        if "FAIL" in statuses:
            item["status"] = "FAIL"
            item["severity"] = max((result["severity"] for result in results), key=lambda s: {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}.get(s, 0))
        elif "NOT VERIFIED" in statuses:
            item["status"] = "NOT VERIFIED"
        elif "REVIEW REQUIRED" in statuses:
            item["status"] = "REVIEW REQUIRED"
        elif statuses == {"NOT APPLICABLE"}:
            item["status"] = "NOT APPLICABLE"
        elif statuses == {"PASS"} and all(result.get("complete") for result in results):
            item["status"] = "PASS"
        else:
            item["status"] = "REVIEW REQUIRED"
        coverage_incomplete = bool(reasons)
        if any(not result.get("complete") for result in results):
            reasons.append("Partial automated evidence only; outstanding checklist requirements: " + item["control"] + " Required evidence: " + item["recommendation"])
        if coverage_incomplete and item["status"] not in {"FAIL", "NOT APPLICABLE"}:
            item["status"] = "NOT VERIFIED"
        item["severity"] = control_severity(item)
        item["resource"] = " | ".join(dict.fromkeys(result["resource"] for result in results))
        item["evidence"] = " | ".join(dict.fromkeys([result["evidence"] for result in results] + reasons))
        item["recommendation"] = " | ".join(dict.fromkeys(result["recommendation"] for result in results))


def scope_gaps(report, zone_id):
    gaps = []
    for gap in report["api_gaps"]:
        endpoint = gap["endpoint"]
        if zone_id is None:
            if not endpoint.startswith("/zones"):
                gaps.append(gap)
        elif endpoint.startswith(f"/zones/{zone_id}") or endpoint == "/zones" or not endpoint.startswith("/zones"):
            gaps.append(gap)
    return gaps


def finalize_row(row, report, zone_id=None):
    scope = {"zones": report["zones"], "zone_discovery_gaps": report.get("zone_discovery_gaps", []), "api_gaps": scope_gaps(report, zone_id)}
    finalize_checklist([row], scope)
    return row


ATTESTATIONS = {}
ATTESTATION_STATUSES = {"PASS", "FAIL", "NOT APPLICABLE"}


def load_attestations(path):
    """CSV columns: control_ref, domain ('*' for every domain, or a domain name or '(account)'), status, reviewer, date, evidence."""
    with open(path, encoding="utf-8", newline="") as handle:
        for line_number, row in enumerate(csv.DictReader(handle), start=2):
            ref = (row.get("control_ref") or "").strip()
            status = (row.get("status") or "").strip().upper()
            if not ref or not status:
                continue
            if status not in ATTESTATION_STATUSES or not (row.get("reviewer") or "").strip() or not (row.get("date") or "").strip():
                print(f"Attestation line {line_number} ignored for {ref}: status must be PASS, FAIL or NOT APPLICABLE, and reviewer and date are required.", file=sys.stderr)
                continue
            domain = (row.get("domain") or "*").strip() or "*"
            ATTESTATIONS[(ref, domain)] = {**row, "status": status}


def apply_attestation(row):
    if row.get("status") != "REVIEW REQUIRED":
        return row
    attestation = ATTESTATIONS.get((row["control_ref"], row.get("domain", ""))) or ATTESTATIONS.get((row["control_ref"], "*"))
    if not attestation:
        return row
    row["status"] = attestation["status"]
    note = (attestation.get("evidence") or "manual review").strip()
    row["evidence"] = f"Attested by {attestation['reviewer'].strip()} on {attestation['date'].strip()}: {note} | " + row.get("evidence", "")
    row["severity"] = control_severity(row)
    return row


def expand_per_domain(report):
    """One checklist row per domain, plus an account-level row for account-scoped results."""
    zone_resources = {zone["resource"] for zone in report["zones"]}
    rows = []
    for item in report["checklist"]:
        results = item.get("_results", [])
        base = {key: val for key, val in item.items() if key != "_results"}
        zone_scoped = any(result["resource"] in zone_resources for result in results)
        if zone_scoped:
            for zone in report["zones"]:
                row = copy.deepcopy(base)
                row["_results"] = [copy.deepcopy(r) for r in results if r["resource"] == zone["resource"]]
                row["resource"] = zone["resource"]
                row["domain"] = zone["name"]
                rows.append(apply_attestation(finalize_row(row, report, zone["id"])))
        account_results = [r for r in results if r["resource"] not in zone_resources]
        if account_results or not zone_scoped:
            row = copy.deepcopy(base)
            row["_results"] = [copy.deepcopy(r) for r in account_results]
            row["domain"] = "(account)" if account_results else "(all domains)"
            rows.append(apply_attestation(finalize_row(row, report, None)))
    return rows


def report_counts(report):
    return dict(Counter(item["status"] for item in report["checklist"]))


def categorise_check(check):
    """Give a raw check result the control reference(s) and domain it maps to, so every CSV/HTML row is categorised."""
    row = dict(check)
    row["control_ref"] = ", ".join(check.get("control_refs") or []) or "Unmapped"
    resource = str(check.get("resource", ""))
    row["domain"] = resource.split(" / ", 1)[1] if " / " in resource else "(account)"
    return row


CSV_FIELDS = ("reference", "domain", "category", "control", "testing_criteria", "status", "severity", "resource", "evidence", "recommendation", "source")


def csv_row(item):
    """One output row in the control-sheet layout: reference, domain, category, control, testing criteria, then results."""
    values = {
        "reference": item.get("control_ref", ""),
        "domain": item.get("domain", ""),
        "category": item.get("category", ""),
        "control": item.get("control", ""),
        "testing_criteria": item.get("testing_criteria") or "",
        "status": item.get("status", ""),
        "severity": item.get("severity", ""),
        "resource": item.get("resource", ""),
        "evidence": item.get("evidence", ""),
        "recommendation": item.get("recommendation", ""),
        "source": item.get("source", ""),
    }
    return {key: values[key] for key in CSV_FIELDS}


def write_reports(report, out_dir: Path, formats):
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    written = []
    if "json" in formats:
        path = out_dir / f"cloudflare-review-{stamp}.json"
        path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
        written.append(path)
    if "csv" in formats:
        path = out_dir / f"cloudflare-review-{stamp}.csv"
        fields = CSV_FIELDS
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for item in report["checklist"]:
                writer.writerow(csv_row(item))
        written.append(path)
        checks_path = out_dir / f"cloudflare-review-{stamp}-checks.csv"
        with checks_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            for check in report["checks"]:
                writer.writerow(csv_row(categorise_check(check)))
        written.append(checks_path)
    if "html" in formats:
        path = out_dir / f"cloudflare-review-{stamp}.html"
        status_classes = {"FAIL": "fail", "NOT VERIFIED": "not-verified", "REVIEW REQUIRED": "review-required", "PASS": "pass", "PASSED": "pass", "NOT APPLICABLE": "not-applicable"}

        def status_badge(status):
            return f'<span class="status status-{status_classes.get(status, "unknown")}">{html.escape(str(status))}</span>'

        rows = []
        for item in report["checklist"]:
            rows.append("<tr>" + "".join(f"<td>{status_badge(item.get(key, '')) if key == 'status' else html.escape(str(item.get(key) or ''))}</td>" for key in ("control_ref", "domain", "category", "control", "testing_criteria", "status", "severity", "resource", "evidence", "recommendation")) + "</tr>")
        table = "\n".join(rows)
        count_text = " | ".join(f"{status_badge(status)}: {html.escape(str(count))}" for status, count in sorted(report["summary"]["status_counts"].items()))
        generated_ist = datetime.fromisoformat(report["generated_at"].replace("Z", "+00:00")).astimezone(timezone(timedelta(hours=5, minutes=30), name="IST"))
        metadata = (
            ("Generated", html.escape(generated_ist.strftime("%Y-%m-%d %H:%M:%S IST (UTC+05:30)"))),
            ("Verifier", html.escape(str(report.get("verifier_version", VERSION)))),
            ("Accounts", html.escape(", ".join(account["name"] for account in report["accounts"]))),
            ("Zones scanned", str(len(report.get("zones", [])))),
            ("Checklist status counts", count_text),
            ("API calls", html.escape(str(report["api_calls"]))),
            ("API permission/coverage gaps", str(len(report["api_gaps"]))),
        )
        metadata_rows = "\n".join(f'<tr><th scope="row">{label}</th><td>{value}</td></tr>' for label, value in metadata)
        content = f"""<!doctype html>
<html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">
<title>Cloudflare Configuration Review</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#17212b}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccd3d9;padding:.5rem;text-align:left;vertical-align:top}}th{{background:#eef2f5}}
    .report-metadata{{margin-bottom:1.5rem;table-layout:fixed;background:#312e81;color:#fff}}
    .report-metadata th,.report-metadata td{{background:#312e81;border-color:#6366f1;overflow-wrap:anywhere}}
    .report-metadata th{{width:30%}}
.status{{display:inline-block;padding:.15rem .4rem;border-radius:4px;font-weight:bold;white-space:nowrap}}
.status-fail{{color:#991b1b;background:#fee2e2}}
.status-not-verified{{color:#92400e;background:#fef3c7}}
.status-review-required{{color:#1e40af;background:#dbeafe}}
.status-pass{{color:#166534;background:#dcfce7}}
.status-not-applicable,.status-unknown{{color:#374151;background:#f3f4f6}}</style>
<h1>Cloudflare Configuration Review</h1>
<table class="report-metadata" aria-label="Report details"><tbody>{metadata_rows}</tbody></table>
<table><thead><tr><th>Reference</th><th>Domain</th><th>Category</th><th>Control</th><th>Testing Criteria</th><th>Status</th><th>Severity</th><th>Resource</th><th>Evidence / Verification Blockers</th><th>Recommendation</th></tr></thead><tbody>{table}</tbody></table>
<h2>API coverage gaps</h2><ul>{''.join(f'<li>{html.escape(g["endpoint"])} (HTTP {g["http_status"]}, API code {html.escape(str(g["api_error_code"]))})</li>' for g in report['api_gaps'])}</ul>
</html>"""
        path.write_text(content, encoding="utf-8")
        written.append(path)
    return written


def self_test():
    import io
    from unittest.mock import Mock, patch

    accounts = [{"id": "first", "name": "Production"}, {"id": "second", "name": "Development"}]
    assert select_accounts(accounts, all_accounts=True) == accounts
    assert select_accounts(accounts, account_names=["Production"])[0]["id"] == "first"
    assert len(select_accounts(accounts, ["first"], ["Production"])) == 1
    for operation in (
        lambda: select_accounts(accounts),
        lambda: select_accounts(accounts, ["missing"]),
        lambda: select_accounts(accounts, ["first"], all_accounts=True),
        lambda: select_accounts(accounts + [{"id": "third", "name": "Production"}], account_names=["Production"]),
        lambda: select_accounts([], all_accounts=True),
    ):
        try:
            operation()
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid scope was accepted")
    with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {}, clear=True):
        credential_file = Path(temporary) / ".env"
        credential_file.write_text('export CLOUDFLARE_API_TOKEN="offline-fixture" # local only\n', encoding="utf-8")
        credential_file.chmod(0o600)
        assert load_token(credential_file) == "offline-fixture"
        with patch.dict(os.environ, {"CLOUDFLARE_API_TOKEN": "environment-fixture"}):
            assert load_token(credential_file) == "environment-fixture"
        credential_file.chmod(0o644)
        try:
            load_token(credential_file)
        except ValueError:
            pass
        else:
            raise AssertionError("Insecure credential permissions were accepted")
        credential_file.chmod(0o600)
        credential_file.write_text('CLOUDFLARE_API_TOKEN="unterminated-fixture\n', encoding="utf-8")
        try:
            load_token(credential_file)
        except ValueError as error:
            assert "unterminated-fixture" not in str(error)
        else:
            raise AssertionError("Malformed credential assignment was accepted")
        link = Path(temporary) / "linked.env"
        link.symlink_to(credential_file)
        try:
            load_token(link)
        except ValueError:
            pass
        else:
            raise AssertionError("Credential symlink was accepted")
    bundled = Path(__file__).resolve().parent.parent / "references" / "checklists"
    checklist = load_checklist(bundled)
    assert len(checklist) > 0
    assert len({item["source_file"] for item in checklist}) == len(CHECKLISTS)
    assert STATUS_ORDER["FAIL"] > STATUS_ORDER["PASS"]

    def fixture_report():
        return {"checklist": load_checklist(bundled), "checks": [], "api_gaps": [], "zones": [{"id": "zone"}]}

    coverage = fixture_report()
    denied = Mock()
    denied.get.side_effect = lambda path, params=None: (_ for _ in ()).throw(CloudflareError(path, 403, "10000"))
    denied.paged.side_effect = lambda path, *args, **kwargs: (_ for _ in ()).throw(CloudflareError(path, 403, "10000"))
    run_zone(denied, coverage, accounts[0], {"id": "zone", "name": "example.invalid"})
    finalize_checklist(coverage["checklist"], coverage)
    tls = next(item for item in coverage["checklist"] if item["control_ref"] == "TLS-02")
    assert tls["status"] == "NOT VERIFIED" and "HTTP 403" in tls["evidence"] and "Zone Settings Read" in tls["evidence"]
    assert all(item["status"] != "PASS" for item in coverage["checklist"])

    settings_values = {"ssl": "strict", "min_tls_version": "1.2", "always_use_https": "on", "automatic_https_rewrites": "on", "security_header": {"strict_transport_security": {"enabled": True}}}
    healthy = Mock()

    def zone_response(path, params=None):
        if path == "/zones/zone/settings":
            raise CloudflareError(path, 404, "1003")
        if "/settings/" in path:
            setting = path.rsplit("/", 1)[-1]
            return {"result": {"id": setting, "value": settings_values[setting]}}
        if path.endswith("/origin_tls_client_auth/settings"):
            return {"result": {"enabled": True}}
        if path.endswith("/bot_management"):
            return {"result": {"fight_mode": True, "enable_js": True}}
        if path.endswith("/dnssec"):
            return {"result": {"status": "active"}}
        if path.endswith("/rulesets"):
            return {"result": []}
        if path.endswith("/logpush/jobs"):
            return {"result": []}
        if path.endswith("/workers/routes"):
            return {"result": []}
        raise AssertionError("Unexpected offline endpoint: " + path)

    healthy.get.side_effect = zone_response
    healthy.paged.side_effect = lambda path, *args, **kwargs: [{"status": "active"}] if path.endswith("/certificate_packs") else []
    coverage = fixture_report()
    run_zone(healthy, coverage, accounts[0], {"id": "zone", "name": "example.invalid"})
    assert not coverage["api_gaps"]
    assert next(item for item in coverage["checks"] if item["id"] == "https-redirect:zone")["status"] == "PASS"
    assert next(item for item in coverage["checks"] if item["id"] == "https-rewrites:zone")["status"] == "PASS"
    finalize_checklist(coverage["checklist"], coverage)
    assert next(item for item in coverage["checklist"] if item["control_ref"] == "TLS-05")["status"] == "PASS"
    assert next(item for item in coverage["checklist"] if item["control_ref"] == "TLS-02")["status"] == "PASS"
    assert next(item for item in coverage["checklist"] if item["control_ref"] == "ORG-06")["status"] == "REVIEW REQUIRED"

    inventory = [{"phase": "http_request_firewall_managed", "kind": "managed", "rules": [{"enabled": True}]}]
    assert enabled_phase_rules(inventory, "http_request_firewall_managed") == []
    inventory.append({"phase": "http_request_firewall_managed", "kind": "zone", "rules": [{"enabled": False}, {"action": "execute"}]})
    assert enabled_phase_rules(inventory, "http_request_firewall_managed") == []
    healthy.get.side_effect = [{"result": [{"id": "ruleset", "phase": "http_request_firewall_managed"}]}, CloudflareError("/zones/zone/rulesets/ruleset", 403, "10000")]
    assert get_rulesets(healthy, fixture_report(), "zones", "zone")[1] is False
    healthy.get.side_effect = [{"result": [], "result_info": {"cursors": {"after": "same"}}}, {"result": [], "result_info": {"cursors": {"after": "same"}}}]
    assert get_rulesets(healthy, fixture_report(), "zones", "zone")[1] is False

    coverage = fixture_report()
    coverage["zone_discovery_gaps"] = ["second"]
    add_check(coverage, "TLS", "synthetic-complete", "Synthetic control", "PASS", "Informational", "first / zone", "Full evidence for one zone only.", "Confirm other account visibility.", control_refs=["TLS-02"], complete=True)
    finalize_checklist(coverage["checklist"], coverage)
    assert next(item for item in coverage["checklist"] if item["control_ref"] == "TLS-02")["status"] == "NOT VERIFIED"

    coverage = fixture_report()
    healthy.get.side_effect = lambda path, params=None: {"result": []}
    healthy.paged.side_effect = lambda path, *args, **kwargs: [{"status": "accepted", "user": {}}] if path.endswith("/members") else []
    run_account(healthy, coverage, accounts[0])
    assert next(item for item in coverage["checks"] if item["id"] == "member-mfa:first")["status"] == "NOT VERIFIED"
    assert not next(item for item in coverage["checklist"] if item["control_ref"] == "ZT-03")["_results"]
    report = {
        "checklist": checklist,
        "checks": [],
        "accounts": [{"id": "offline", "name": "Offline test"}],
        "api_gaps": [],
        "api_calls": 0,
        "generated_at": "2026-11-17T22:45:00+00:00",
        "summary": {"status_counts": {"PASS": 1}},
    }
    sample = checklist[0]
    add_check(report, sample["category"], "offline-test", sample["control"], "PASS", "Informational", "Offline test", "Synthetic local evidence.", "No action required.", control_refs=[sample["control_ref"]], complete=True)
    finalize_checklist(report["checklist"])
    assert report["checklist"][0]["status"] == "PASS"
    status_styles = {"FAIL": ("fail", "#991b1b", "#fee2e2"), "NOT VERIFIED": ("not-verified", "#92400e", "#fef3c7"), "REVIEW REQUIRED": ("review-required", "#1e40af", "#dbeafe"), "PASS": ("pass", "#166534", "#dcfce7"), "PASSED": ("pass", "#166534", "#dcfce7"), "NOT APPLICABLE": ("not-applicable", "#374151", "#f3f4f6")}
    report["checks"].extend({"status": status} for status in status_styles)
    with tempfile.TemporaryDirectory() as temporary:
        outputs = write_reports(report, Path(temporary), {"csv", "json", "html"})
        assert len(outputs) == 4 and all(path.is_file() and path.stat().st_size > 0 for path in outputs)
        html_report = next(path for path in outputs if path.suffix == ".html").read_text(encoding="utf-8")
        assert "Synthetic local evidence." in html_report
        for status, (css_class, foreground, background) in status_styles.items():
            assert f'status-{css_class}' in html_report
            assert f"color:{foreground};background:{background}" in html_report
        assert '<th scope="row">Checklist status counts</th><td><span class="status status-pass">PASS</span>: 1</td>' in html_report
        assert '<table class="report-metadata" aria-label="Report details">' in html_report
        assert '<th scope="row">Generated</th><td>2026-11-18 04:15:00 IST (UTC+05:30)</td>' in html_report
        assert 'background:#312e81;color:#fff' in html_report
        for label in ("Verifier", "Accounts", "Zones scanned", "API calls", "API permission/coverage gaps"):
            assert f'<th scope="row">{label}</th>' in html_report
        assert report["generated_at"] == "2026-11-17T22:45:00+00:00"
        json_report = json.loads(next(path for path in outputs if path.suffix == ".json").read_text(encoding="utf-8"))
        assert json_report["generated_at"] == report["generated_at"]
    fake_api = Mock()
    fake_api.calls = 0
    fake_api.get.side_effect = lambda path, params=None: {"result": {"status": "active", "expires_on": "2030-01-01"} if path == "/user/tokens/verify" else {}}
    fake_api.paged.side_effect = lambda path, *args, **kwargs: accounts if path == "/accounts" else []
    module = sys.modules[__name__]
    with tempfile.TemporaryDirectory() as temporary, patch.object(module, "CloudflareAPI", return_value=fake_api), patch.object(module, "load_token", return_value="offline-fixture"), patch.object(module, "run_account") as account_scan, patch("sys.stdout", new_callable=io.StringIO):
        assert main(["--all-accounts", "--format", "html", "--output-dir", temporary]) == 0
        assert account_scan.call_count == len(accounts)
        artifacts = list(Path(temporary).iterdir())
        assert len(artifacts) == 1 and artifacts[0].suffix == ".html"
        assert artifacts[0].stat().st_size > 0
        fake_api.paged.side_effect = lambda path, *args, **kwargs: accounts if path == "/accounts" else (_ for _ in ()).throw(CloudflareError(path, 403, "10000"))
        account_scan.reset_mock()
        assert main(["--all-accounts", "--format", "html", "--output-dir", temporary]) == 0
        assert account_scan.call_count == len(accounts)
    print(f"Self-test passed: {len(checklist)} bundled controls; credential security, account selection, three formats, denied APIs, setting fallbacks, missing MFA fields, ruleset completeness, partial scope, compound controls, and mocked all-account HTML execution verified offline.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only Cloudflare checklist review (no Prowler).")
    parser.add_argument("--account-id", action="append", default=[], help="Authorized Cloudflare account ID; repeat for multiple selected accounts.")
    parser.add_argument("--account-name", action="append", default=[], help="Exact authorized account name; duplicate names require an ID.")
    parser.add_argument("--all-accounts", action="store_true", help="Explicitly authorize scanning all accounts accessible to the token.")
    parser.add_argument("--env-file", type=Path, help="Local owner-only .env file path, never a token value.")
    parser.add_argument("--list-accounts", action="store_true", help="Verify the configured token and list accessible accounts only.")
    parser.add_argument("--checklists-dir", type=Path, default=SKILL_ROOT / "references" / "checklists", help="Bundled checklist directory by default.")
    parser.add_argument("--output-dir", type=Path, default=Path("output"), help="Directory for requested reports.")
    parser.add_argument("--format", action="append", choices=("csv", "json", "html"), dest="formats", help="Requested report format; repeat for multiple formats.")
    parser.add_argument("--zone", action="append", default=[], dest="zone_names", help="Scan only this domain name; repeat for several. Omit to scan every domain in the selected accounts.")
    parser.add_argument("--attestations", default="", help="CSV of manual review outcomes (control_ref, domain, status, reviewer, date, evidence). Replaces REVIEW REQUIRED rows only.")
    parser.add_argument("--probe-origin", action="store_true", help="Opt-in: send HTTPS requests straight to DNS-only origin IPs with curl to test ORG-02. Run from outside allowed networks.")
    parser.add_argument("--self-test", action="store_true", help="Run offline sanity checks; no credentials or network access.")
    args = parser.parse_args(argv)
    global PROBE_ORIGIN
    PROBE_ORIGIN = args.probe_origin
    if args.self_test:
        self_test()
        return 0

    if not args.list_accounts:
        if not (args.account_id or args.account_name or args.all_accounts):
            parser.error("Select account names/IDs or explicitly authorize --all-accounts.")
        if args.all_accounts and (args.account_id or args.account_name):
            parser.error("Use --all-accounts or selected account names/IDs, not both.")
        if not args.formats:
            parser.error("Select one or more --format values: csv, json, html.")
    try:
        token = load_token(args.env_file)
    except ValueError as error:
        parser.error(str(error))
    api = CloudflareAPI(token)

    verify = {}
    verify_error = None

# First, attempt the token verification endpoint.
    try:
        verify = api.get("/user/tokens/verify").get("result") or {}
    except CloudflareError as error:
        verify_error = error

# Independently validate access through the Accounts API.
    try:
        accounts = api.paged("/accounts", per_page=50)
    except CloudflareError as error:
        print(f"Unable to access Cloudflare accounts: {error}", file=sys.stderr)
        return 2

# Continue if account access succeeds, even if token verification fails.
    if verify_error:
        print(
            f"WARNING: Token verification endpoint unavailable "
            f"({verify_error}). Accounts API access succeeded.",
            file=sys.stderr
        )
    elif verify.get("status") != "active":
        print(
            "WARNING: Token status could not be confirmed as active.",
            file=sys.stderr
        )

    if args.list_accounts:
        for account in accounts:
            print(f"{account.get('name', 'Unnamed account')}\t{account.get('id', '')}")
        return 0
    try:
        selected_accounts = select_accounts(accounts, args.account_id, args.account_name, args.all_accounts)
    except ValueError as error:
        parser.error(str(error))
    try:
        checklist = load_checklist(args.checklists_dir)
    except (OSError, FileNotFoundError) as error:
        parser.error(str(error))

    report = {
        "schema_version": 1,
        "verifier_version": VERSION,
        "generated_at": now_utc(),
        "auth": {"method": "Cloudflare API Token", "token_status": verify.get("status"), "expires_on": verify.get("expires_on")},
        "accounts": [{"id": account["id"], "name": account.get("name", "Unnamed account")} for account in selected_accounts],
        "zones": [],
        "checklist": checklist,
        "checks": [],
        "api_gaps": [],
        "api_calls": 0,
        "summary": {},
    }
    for account in selected_accounts:
        account_id = account["id"]
        account_info, account_ok = safe_get(api, report, f"/accounts/{account_id}")
        if account_ok and isinstance(account_info, dict):
            account = {**account, **account_info}
        zones, zones_ok = safe_get(api, report, "/zones", {"account.id": account_id, "per_page": 50}, paged=True, per_page=50)
        if zones_ok and not zones:
            report.setdefault("zone_discovery_gaps", []).append(account_id)
        elif not zones_ok:
            report.setdefault("zone_discovery_gaps", []).append(account_id)
        for zone in zones or []:
            if args.zone_names and zone.get("name") not in args.zone_names:
                continue
            resource = f"{account.get('name', account_id)} / {zone.get('name', zone.get('id'))}"
            report["zones"].append({"id": zone.get("id"), "name": zone.get("name"), "resource": resource, "account_id": account_id, "type": zone.get("type"), "status": zone.get("status"), "paused": zone.get("paused")})
            run_zone(api, report, account, zone)
        run_account(api, report, account)

    if args.attestations:
        load_attestations(args.attestations)
    report["checklist"] = expand_per_domain(report)
    report["api_calls"] = api.calls
    report["summary"] = {
        "status_counts": report_counts(report),
        "automated_check_counts": dict(Counter(item["status"] for item in report["checks"])),
        "accounts_scanned": len(selected_accounts),
        "zones_scanned": len(report["zones"]),
        "checklist_items": len(report["checklist"]),
        "api_coverage_gaps": len(report["api_gaps"]),
    }
    paths = write_reports(report, args.output_dir, set(args.formats))
    for path in paths:
        print(path)
    print(json.dumps(report["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())