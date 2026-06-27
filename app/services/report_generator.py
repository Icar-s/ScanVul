from typing import Any, Dict


def _escape_pdf_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def generate_pdf(scan_data: Dict[str, Any]) -> bytes:
    lines = [
        "VulnScanner Report",
        f"Target: {scan_data.get('target', 'unknown')}",
        f"Status: {scan_data.get('status', 'unknown')}",
        f"Generated at: {scan_data.get('generated_at', 'unknown')}",
        "",
        "Hosts:",
    ]
    for host in scan_data.get("hosts", []):
        lines.append(f"- {host.get('ip')} ({host.get('status')})")
        for port in host.get("open_ports", []):
            lines.append(f"  Port {port.get('port')}/{port.get('protocol')}: {port.get('service') or 'unknown'}")
        for vuln in host.get("vulnerabilities", []):
            lines.append(f"  CVE: {vuln.get('cve')} ({vuln.get('severity')})")
        lines.append("")

    content_text = "\n".join(lines)
    escaped = _escape_pdf_text(content_text)
    content_stream = f"BT /F1 10 Tf 50 770 Td ({escaped}) Tj ET"
    content_bytes = content_stream.encode("latin-1", "replace")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(content_bytes)} >>\nstream\n".encode("ascii") + content_bytes + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)

    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    pdf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)
