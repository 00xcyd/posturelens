from sqlalchemy import select

from app.models import Account, Finding
from app.services.scans import run_scan


async def test_demo_scan_resolves_fixed_findings(session_factory):
    async with session_factory() as session:
        account = Account(
            name="Demo AWS Account",
            aws_account_id="123456789012",
            mode="demo",
        )
        session.add(account)
        await session.commit()
        await session.refresh(account)

        first_scan = await run_scan(session, account)
        assert first_scan.finding_count == 7

        findings = (await session.scalars(select(Finding))).all()
        assert len(findings) == 7
        assert all(finding.status == "open" for finding in findings)

        second_scan = await run_scan(session, account, fixed=True)
        assert second_scan.finding_count == 5

        findings = (await session.scalars(select(Finding))).all()
        assert len(findings) == 7
        resolved = [finding for finding in findings if finding.status == "resolved"]
        assert {finding.check_id for finding in resolved} == {
            "s3_public_bucket",
            "sg_open_ssh",
        }


async def test_aws_scan_failure_is_recorded(session_factory, monkeypatch):
    class FailingScanner:
        def __init__(self, **kwargs):
            pass

        def scan(self):
            raise RuntimeError("assume role denied")

    monkeypatch.setattr("app.services.scans.AwsScanner", FailingScanner)

    async with session_factory() as session:
        account = Account(
            name="AWS sandbox",
            aws_account_id="123456789012",
            role_arn="arn:aws:iam::123456789012:role/PostureLensReadOnly",
            external_id="test-external-id",
            mode="aws",
        )
        session.add(account)
        await session.commit()
        await session.refresh(account)

        scan = await run_scan(session, account)

        assert scan.status == "failed"
        assert "assume role denied" in (scan.error or "")
