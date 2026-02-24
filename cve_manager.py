"""
CVE Manager: Identificación, gestión y priorización de vulnerabilidades.
Utiliza la API del National Vulnerability Database (NVD) de NIST.
"""

import json
import urllib.request
import urllib.parse
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Optional


@dataclass
class CVERecord:
    """Registro de una vulnerabilidad CVE."""
    cve_id: str
    description: str
    severity: str
    cvss_score: float
    cwe_id: Optional[str]
    published: str
    references: list[str]
    affected_products: list[str]


def search_cve(
    cve_id: Optional[str] = None,
    keyword: Optional[str] = None,
    cwe_id: Optional[str] = None,
    severity: Optional[str] = None,
    results_per_page: int = 5,
    api_key: Optional[str] = None,
) -> list[CVERecord]:
    """
    Busca CVEs en la base de datos NVD.

    Args:
        cve_id: ID específico (ej: CVE-2024-1234)
        keyword: Palabra clave para buscar
        cwe_id: Filtrar por CWE (ej: CWE-477)
        severity: CRITICAL, HIGH, MEDIUM, LOW
        results_per_page: Máximo de resultados
        api_key: API key de NVD (opcional, aumenta rate limit)
    """
    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    params = []
    if cve_id:
        params.append(("cveId", cve_id))
    if keyword:
        params.append(("keywordSearch", keyword))
    if cwe_id:
        params.append(("cweId", cwe_id))
    if severity:
        params.append(("cvssV3Severity", severity.upper()))

    url = f"{base_url}?{'&'.join(f'{k}={urllib.parse.quote(str(v))}' for k, v in params)}&resultsPerPage={results_per_page}"

    request = urllib.request.Request(url)
    request.add_header("Accept", "application/json")
    if api_key:
        request.add_header("apiKey", api_key)

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode())
    except urllib.error.HTTPError as e:
        if e.code == 403:
            raise Exception("Rate limit excedido. Usa API key: https://nvd.nist.gov/developers/request-an-api-key")
        raise

    records = []
    for vuln in data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id_val = cve.get("id", "N/A")

        descriptions = cve.get("descriptions", [])
        desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "Sin descripción")

        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key)
            if arr and isinstance(arr, list):
                cvss_data = arr[0]
                break
        else:
            cvss_data = {}

        cvss_info = cvss_data.get("cvssData", cvss_data) if isinstance(cvss_data, dict) else {}
        severity_val = cvss_info.get("baseSeverity") or cvss_info.get("severity", "UNKNOWN")
        score = float(cvss_info.get("baseScore", 0) or 0)

        cwe_list = cve.get("weaknesses", [{}])
        cwe_val = None
        if cwe_list and cwe_list[0].get("description"):
            cwe_val = cwe_list[0]["description"][0].get("value") if cwe_list[0]["description"] else None

        refs = [r.get("url", "") for r in cve.get("references", [])[:5] if r.get("url")]

        configs = cve.get("configurations", [])
        products = []
        for cfg in configs:
            for node in cfg.get("nodes", []):
                for match in node.get("cpeMatch", node.get("matchCriteria", [])):
                    criteria = match.get("criteria", "") if isinstance(match, dict) else ""
                    if criteria:
                        products.append(str(criteria)[:80])

        records.append(CVERecord(
            cve_id=cve_id_val,
            description=desc[:500],
            severity=severity_val,
            cvss_score=score,
            cwe_id=cwe_val,
            published=cve.get("published", "N/A"),
            references=refs[:5],
            affected_products=list(set(products))[:3],
        ))

    return records


def prioritize_by_risk(records: list[CVERecord]) -> list[CVERecord]:
    """Ordena CVEs por riesgo: CRITICAL > HIGH > MEDIUM > LOW."""
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    return sorted(
        records,
        key=lambda r: (order.get(r.severity, 99), -r.cvss_score)
    )


def export_to_json(records: list[CVERecord], filepath: str) -> None:
    """Exporta los registros CVE a un archivo JSON."""
    data = [asdict(r) for r in records]
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def get_cwe477_examples(api_key: Optional[str] = None) -> list[CVERecord]:
    """Obtiene ejemplos de CVEs relacionados con CWE-477 (funciones obsoletas)."""
    return search_cve(cwe_id="CWE-477", results_per_page=10, api_key=api_key)
