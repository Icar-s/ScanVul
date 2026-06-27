import re
from typing import Any, Dict, List, Optional


CVES_BY_KEYWORD: Dict[str, List[Dict[str, Any]]] = {
    "nginx": [
        {
            "cve": "CVE-2021-23017",
            "severity": "high",
            "summary": "Falha em processamento de requests em servidores NGINX.",
            "source": "dataset-local",
        }
    ],
    "openssh": [
        {
            "cve": "CVE-2023-48795",
            "severity": "medium",
            "summary": "Vulnerabilidade de downgrade e tampering em SSH.",
            "source": "dataset-local",
        }
    ],
    "apache": [
        {
            "cve": "CVE-2021-42013",
            "severity": "high",
            "summary": "Exploração em servidores Apache HTTP Server com caminhos malformados.",
            "source": "dataset-local",
        }
    ],
    "http": [
        {
            "cve": "CVE-2023-23397",
            "severity": "medium",
            "summary": "Vulnerabilidade potencial em serviços HTTP expostos.",
            "source": "dataset-local",
        }
    ],
    "redis": [
        {
            "cve": "CVE-2022-0543",
            "severity": "medium",
            "summary": "Execução remota de código em configurações inseguras do Redis.",
            "source": "dataset-local",
        }
    ],
    "postgresql": [
        {
            "cve": "CVE-2023-2454",
            "severity": "medium",
            "summary": "Vulnerabilidade de autenticação em versões antigas do PostgreSQL.",
            "source": "dataset-local",
        }
    ],
    "vsftpd": [
        {
            "cve": "CVE-2011-0762",
            "severity": "medium",
            "summary": "Exploração de backdoor em versões antigas do vsftpd.",
            "source": "dataset-local",
        }
    ],
}


def _normalize(value: Optional[str]) -> str:
    if not value:
        return ""
    return re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()


def lookup_cves(service: Optional[str] = None, product: Optional[str] = None, version: Optional[str] = None) -> List[Dict[str, Any]]:
    needles = []
    for candidate in (product, service, version):
        normalized = _normalize(candidate)
        if normalized:
            needles.append(normalized)

    for needle in needles:
        for key, vulnerabilities in CVES_BY_KEYWORD.items():
            if needle.startswith(key) or needle in key or key in needle:
                return vulnerabilities
    return []
