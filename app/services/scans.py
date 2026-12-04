from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Account, Finding, Scan
from app.scanner.aws import AwsScanner
from app.scanner.demo import DemoScanner


async def run_scan(db: AsyncSession, account: Account, *, fixed: bool = False) -> Scan:
    """Run a scan and upsert findings for the account.

    A finding that disappears from a later scan is marked resolved, which is
    what makes the "fix it, rescan" demo work.
    """
    now = datetime.now(UTC)
    scan = Scan(account_id=account.id, mode=account.mode, status="running", started_at=now)
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    try:
        if account.mode == "demo":
            results = DemoScanner(fixed=fixed).scan()
        elif account.mode == "aws":
            results = AwsScanner(
                role_arn=account.role_arn,
                external_id=account.external_id,
                expected_account_id=account.aws_account_id,
            ).scan()
        else:
            raise ValueError(f"Unsupported account mode: {account.mode}")
    except Exception as exc:
        scan.status = "failed"
        scan.error = str(exc)[:1000]
        scan.finished_at = datetime.now(UTC)
        await db.commit()
        await db.refresh(scan)
        return scan

    existing_rows = (
        await db.scalars(select(Finding).where(Finding.account_id == account.id))
    ).all()
    existing = {(finding.check_id, finding.resource): finding for finding in existing_rows}
    seen: set[tuple[str, str]] = set()

    for result in results:
        key = (result.check_id, result.resource)
        seen.add(key)
        finding = existing.get(key)
        if finding:
            finding.scan_id = scan.id
            finding.last_seen = now
            finding.title = result.title
            finding.description = result.description
            finding.severity = result.severity
            finding.remediation = result.remediation
            finding.metadata_json = result.metadata
            if finding.status == "resolved":
                finding.status = "open"
                finding.resolved_at = None
        else:
            db.add(
                Finding(
                    scan_id=scan.id,
                    account_id=account.id,
                    check_id=result.check_id,
                    title=result.title,
                    description=result.description,
                    severity=result.severity,
                    resource=result.resource,
                    resource_type=result.resource_type,
                    remediation=result.remediation,
                    status="open",
                    first_seen=now,
                    last_seen=now,
                    metadata_json=result.metadata,
                )
            )

    for key, finding in existing.items():
        if key not in seen and finding.status not in ("resolved", "false_positive"):
            finding.status = "resolved"
            finding.resolved_at = now

    scan.status = "completed"
    scan.finished_at = datetime.now(UTC)
    scan.finding_count = len(results)
    await db.commit()
    await db.refresh(scan)
    return scan
