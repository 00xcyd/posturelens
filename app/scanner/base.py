from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class FindingResult:
    check_id: str
    title: str
    description: str
    severity: str
    resource: str
    resource_type: str
    remediation: str
    metadata: dict[str, Any] = field(default_factory=dict)


class Scanner:
    def scan(self) -> list[FindingResult]:
        raise NotImplementedError
