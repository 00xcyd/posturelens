from app.scanner.demo import DemoScanner


def test_demo_scanner_has_expected_checks():
    findings = DemoScanner().scan()
    assert len(findings) == 7
    assert {finding.severity for finding in findings} == {
        "critical",
        "high",
        "medium",
        "info",
    }
    assert all(finding.remediation for finding in findings)
    assert {"s3_public_bucket", "sg_open_ssh"} <= {finding.check_id for finding in findings}


def test_fixed_scan_omits_remediated_findings():
    findings = DemoScanner(fixed=True).scan()
    check_ids = {finding.check_id for finding in findings}
    assert "s3_public_bucket" not in check_ids
    assert "sg_open_ssh" not in check_ids
    assert len(findings) == 5
