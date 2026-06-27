import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.vulns.cve_lookup import lookup_cves


class ScanError(RuntimeError):
    pass


def _sanitize_target(target: str) -> str:
    candidate = target.strip()
    if not candidate:
        raise ScanError("O alvo não pode ficar vazio")
    blocked = {";", "&", "|", "`", "$", "<", ">", "\n", "\r"}
    if any(char in candidate for char in blocked):
        raise ScanError("O alvo contém caracteres inválidos")
    return candidate


def _build_ports_argument(ports: Optional[str]) -> List[str]:
    if not ports:
        return []
    cleaned = ports.strip().replace(" ", "")
    if not re.fullmatch(r"[\d,\-/]+", cleaned):
        raise ScanError("Formato de portas inválido")
    return ["-p", cleaned]


def scan_target(target: str, ports: Optional[str] = None) -> Dict[str, Any]:
    target_value = _sanitize_target(target)
    port_args = _build_ports_argument(ports)

    command = ["nmap", "-Pn", "-T4", "-sV", "--open", "-oX", "-", *port_args, target_value]

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ScanError("O executável do Nmap não foi encontrado. Instale o Nmap e tente novamente.") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScanError("A varredura excedeu o tempo limite") from exc

    if completed.returncode not in {0, 1}:
        raise ScanError(completed.stderr.strip() or completed.stdout.strip() or "Falha ao executar o Nmap")

    try:
        root = ET.fromstring(completed.stdout)
    except ET.ParseError as exc:
        raise ScanError("Não foi possível interpretar o XML retornado pelo Nmap") from exc

    hosts: List[Dict[str, Any]] = []
    for host in root.findall("./host"):
        address = host.find("./address")
        ip = address.attrib.get("addr") if address is not None else "unknown"
        status = host.find("./status")
        status_value = status.attrib.get("state") if status is not None else "unknown"
        open_ports: List[Dict[str, Any]] = []
        for port in host.findall("./ports/port"):
            state = port.find("./state")
            if state is None or state.attrib.get("state") != "open":
                continue
            service = port.find("./service")
            service_name = service.attrib.get("name") if service is not None else None
            product = service.attrib.get("product") if service is not None else None
            version = service.attrib.get("version") if service is not None else None
            extrainfo = service.attrib.get("extrainfo") if service is not None else None
            cpe = service.attrib.get("cpe") if service is not None else None
            open_ports.append(
                {
                    "port": int(port.attrib.get("portid", "0")),
                    "protocol": port.attrib.get("protocol", "tcp"),
                    "state": state.attrib.get("state", "open"),
                    "service": service_name,
                    "product": product,
                    "version": version,
                    "extrainfo": extrainfo,
                    "cpe": cpe,
                }
            )
        vulnerabilities = []
        for port in open_ports:
            vulnerabilities.extend(
                lookup_cves(
                    service=port.get("service"),
                    product=port.get("product"),
                    version=port.get("version"),
                )
            )
        seen_cves = set()
        unique_vulns = []
        for vuln in vulnerabilities:
            if vuln["cve"] in seen_cves:
                continue
            seen_cves.add(vuln["cve"])
            unique_vulns.append(vuln)
        hosts.append(
            {
                "ip": ip,
                "status": status_value,
                "open_ports": open_ports,
                "services": sorted({port["service"] for port in open_ports if port.get("service")}),
                "vulnerabilities": unique_vulns,
            }
        )

    summary = {
        "hosts_scanned": len(hosts),
        "open_ports_count": sum(len(host["open_ports"]) for host in hosts),
        "service_count": sum(len(host["services"]) for host in hosts),
        "vulnerability_count": sum(len(host["vulnerabilities"]) for host in hosts),
    }

    return {
        "target": target_value,
        "status": "success",
        "hosts": hosts,
        "summary": summary,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
