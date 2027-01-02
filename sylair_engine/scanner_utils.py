"""Target validation, structured Nmap XML parsing, and CVSS v3/v2 triage utilities."""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)

_SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "NONE": 0,
    "UNKNOWN": -1,
}


@dataclass(frozen=True)
class DiscoveredService:
    """Normalized open service record parsed from Nmap XML output."""

    host: str
    port: int
    protocol: str
    name: str
    product: str
    version: str
    cpes: List[str] = field(default_factory=list)

    @property
    def display_name(self) -> str:
        base = f"{self.product} {self.version}".strip()
        return base or self.name


def validate_target(target: str) -> str:
    """Validate and normalize a scan target (IP, CIDR, or RFC-1123 hostname).

    Rejects Nmap argument-injection strings (leading dashes), whitespace,
    shell metacharacters, and path traversal tokens.
    """
    if not isinstance(target, str):
        raise ValueError("Target must be a string.")
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target cannot be empty.")
    if cleaned.startswith("-"):
        raise ValueError("Target cannot start with '-' (argument injection rejected).")
    if any(ch in cleaned for ch in (" ", "\t", "\n", "\r", ";", "|", "&", "$", "`", "\\", "..")):
        raise ValueError("Target contains disallowed whitespace or control characters.")

    try:
        if "/" in cleaned:
            net = ipaddress.ip_network(cleaned, strict=False)
            return str(net)
        addr = ipaddress.ip_address(cleaned)
        return str(addr)
    except ValueError:
        pass

    if "/" in cleaned:
        raise ValueError("Invalid CIDR target.")
    if not _HOSTNAME_RE.match(cleaned):
        raise ValueError(f"Invalid hostname or IP target: {cleaned!r}")
    return cleaned.lower()


def safe_output_dirname(target: str, timestamp: str) -> str:
    """Build a filesystem-safe directory name for recon output artifacts."""
    validated = validate_target(target)
    safe_target = re.sub(r"[^a-zA-Z0-9._-]", "_", validated)
    safe_ts = re.sub(r"[^0-9_-]", "", timestamp.strip()) or "unknown"
    return f"sylair_recon_{safe_target}_{safe_ts}"


def parse_nmap_xml(xml_text: str) -> List[DiscoveredService]:
    """Parse Nmap XML output safely with ElementTree and return open services."""
    if not xml_text or not xml_text.strip():
        return []
    root = ET.fromstring(xml_text)
    services: List[DiscoveredService] = []
    seen = set()

    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        host_addr = addr_el.attrib.get("addr", "unknown") if addr_el is not None else "unknown"
        ports_el = host_el.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            try:
                port_num = int(port_el.attrib.get("portid", "0"))
            except ValueError:
                continue
            protocol = port_el.attrib.get("protocol", "tcp")
            svc_el = port_el.find("service")
            if svc_el is None:
                name, product, version, cpes = "unknown", "unknown", "", []
            else:
                name = svc_el.attrib.get("name", "unknown")
                product = svc_el.attrib.get("product") or name
                version = svc_el.attrib.get("version", "")
                cpes = [c.text.strip() for c in svc_el.findall("cpe") if c.text and c.text.strip()]

            dedup_key = (host_addr, port_num, protocol, product, version)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            services.append(
                DiscoveredService(
                    host=host_addr,
                    port=port_num,
                    protocol=protocol,
                    name=name,
                    product=product,
                    version=version,
                    cpes=cpes,
                )
            )
    return services


def classify_cvss_severity(score: Optional[float]) -> str:
    """Map a CVSS v3.x numeric base score (0.0-10.0) to a severity label."""
    if score is None:
        return "UNKNOWN"
    if score < 0.0 or score > 10.0:
        raise ValueError(f"CVSS score out of range: {score}")
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def _extract_cvss_score(metrics: Dict[str, Any]) -> Optional[float]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if isinstance(entries, list) and entries:
            cvss_data = entries[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def extract_nvd_findings(nvd_payload: Dict[str, Any], max_desc_len: int = 220) -> List[Dict[str, Any]]:
    """Extract and severity-sort CVE findings from an NVD API v2.0 JSON payload."""
    findings: List[Dict[str, Any]] = []
    for item in nvd_payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue
        descriptions = cve.get("descriptions", [])
        en_desc = next(
            (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
            descriptions[0].get("value", "") if descriptions else "",
        )
        score = _extract_cvss_score(cve.get("metrics", {}))
        severity = classify_cvss_severity(score)
        findings.append(
            {
                "cve": cve_id,
                "score": score,
                "severity": severity,
                "desc": en_desc[:max_desc_len],
            }
        )

    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f["severity"], -1),
            f["score"] if f["score"] is not None else -1.0,
            f["cve"],
        ),
        reverse=True,
    )
    return findings


def render_executive_markdown(
    target: str,
    services: List[DiscoveredService],
    findings_by_service: Dict[str, List[Dict[str, Any]]],
) -> str:
    """Render a prioritized Markdown executive summary from parsed services and CVEs."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for cves in findings_by_service.values():
        for entry in cves:
            sev = entry.get("severity", "UNKNOWN")
            counts[sev] = counts.get(sev, 0) + 1

    lines = [
        f"# SylAIR Recon Executive Report — `{target}`",
        "",
        "## Severity Summary",
        "",
        "| Critical | High | Medium | Low | Unknown |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {counts['UNKNOWN']} |",
        "",
        "## Open Services & Prioritized CVEs",
        "",
    ]

    if not services:
        lines.append("No open services detected.")
        return "\n".join(lines) + "\n"

    for svc in services:
        lines.append(f"### {svc.host}:{svc.port}/{svc.protocol} — {svc.display_name}")
        cves = findings_by_service.get(svc.display_name, [])
        if not cves:
            lines.append("- No matched NVD CVEs.")
        else:
            for c in cves:
                score_str = f"{c['score']:.1f}" if c.get("score") is not None else "N/A"
                lines.append(f"- **[{c['severity']} | {score_str}] {c['cve']}**: {c['desc']}")
        lines.append("")

    return "\n".join(lines)
