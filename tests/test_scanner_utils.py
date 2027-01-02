import unittest

from sylair_engine.scanner_utils import (
    classify_cvss_severity,
    extract_nvd_findings,
    parse_nmap_xml,
    render_executive_markdown,
    safe_output_dirname,
    validate_target,
)


SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1">
          <cpe>cpe:/a:openbsd:openssh:8.2p1</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="filtered"/>
        <service name="http" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestScannerUtils(unittest.TestCase):
    def test_validate_target_accepts_ip_cidr_and_domain(self):
        self.assertEqual(validate_target("192.168.1.10"), "192.168.1.10")
        self.assertEqual(validate_target("10.0.0.5/24"), "10.0.0.0/24")
        self.assertEqual(validate_target("Example.COM"), "example.com")

    def test_validate_target_rejects_flag_injection_and_traversal(self):
        for bad in ("--script=vuln", "-oN /tmp/pwn", "example.com; id", "../etc/passwd", ""):
            with self.assertRaises(ValueError):
                validate_target(bad)

    def test_safe_output_dirname_sanitizes_cidr(self):
        self.assertEqual(
            safe_output_dirname("10.0.0.0/24", "20270102_135500"),
            "sylair_recon_10.0.0.0_24_20270102_135500",
        )

    def test_parse_nmap_xml_returns_only_open_services(self):
        services = parse_nmap_xml(SAMPLE_NMAP_XML)
        self.assertEqual(len(services), 2)
        self.assertEqual(services[0].port, 22)
        self.assertEqual(services[0].display_name, "OpenSSH 8.2p1")
        self.assertEqual(services[0].cpes, ["cpe:/a:openbsd:openssh:8.2p1"])
        self.assertEqual(services[1].port, 443)
        self.assertEqual(services[1].product, "nginx")

    def test_classify_cvss_severity_and_nvd_sorting(self):
        self.assertEqual(classify_cvss_severity(9.8), "CRITICAL")
        self.assertEqual(classify_cvss_severity(7.5), "HIGH")
        self.assertEqual(classify_cvss_severity(5.3), "MEDIUM")
        self.assertEqual(classify_cvss_severity(2.1), "LOW")
        self.assertEqual(classify_cvss_severity(None), "UNKNOWN")

        payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-0001",
                        "descriptions": [{"lang": "en", "value": "Medium info leak"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.3}}]},
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2024-9999",
                        "descriptions": [{"lang": "en", "value": "Critical RCE"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                    }
                },
            ]
        }
        findings = extract_nvd_findings(payload)
        self.assertEqual([f["cve"] for f in findings], ["CVE-2024-9999", "CVE-2024-0001"])
        self.assertEqual(findings[0]["severity"], "CRITICAL")

    def test_render_executive_markdown_includes_summary_counts(self):
        services = parse_nmap_xml(SAMPLE_NMAP_XML)
        findings = {
            "OpenSSH 8.2p1": [
                {"cve": "CVE-2024-9999", "score": 9.8, "severity": "CRITICAL", "desc": "Critical RCE"}
            ]
        }
        md = render_executive_markdown("192.168.1.10", services, findings)
        self.assertIn("| 1 | 0 | 0 | 0 | 0 |", md)
        self.assertIn("[CRITICAL | 9.8] CVE-2024-9999", md)


if __name__ == "__main__":
    unittest.main()
