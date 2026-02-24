"""
Deps Scanner: Análisis de dependencias con Trivy/Grype (CWE-1035, CWE-1395)
==========================================================================
Ejecuta Trivy o Grype sobre proyecto/imagen Docker, parsea JSON y mapea
hallazgos a CWE-1035 (componentes con vulnerabilidades conocidas) y
CWE-1395 (componentes vulnerables de terceros).

Uso:
  - Requiere Trivy (https://github.com/aquasecurity/trivy) o
    Grype (https://github.com/anchore/grype) instalado.
"""

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional


# CWE asociado: componente vulnerable de terceros (detectable por Trivy/Grype)
CWE_IDS = ("CWE-1035", "CWE-1395")


@dataclass
class DepFinding:
    """Hallazgo de dependencia vulnerable (CWE-1035, CWE-1395)."""
    component: str           # Nombre del paquete/librería
    cve_id: str              # CVE-ID o GHSA-ID
    severity: str            # CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
    installed_version: str
    fixed_version: str       # Vacío si no hay fix conocido
    cwe_id: str              # CWE-1035 o CWE-1395
    description: str
    target: str              # Target escaneado (archivo, dir, imagen)
    scanner: str             # "trivy" o "grype"
    primary_url: str = ""
    fix_status: str = ""     # "fixed", "unfixed", "wont-fix", etc.


def _find_scanner() -> Optional[str]:
    """Detecta si Trivy o Grype está instalado."""
    if shutil.which("trivy"):
        return "trivy"
    if shutil.which("grype"):
        return "grype"
    return None


def _run_trivy(path: str, is_image: bool) -> Optional[dict]:
    """Ejecuta Trivy y retorna el JSON parseado."""
    cmd = ["trivy", "-f", "json", "-q"]
    if is_image:
        cmd.extend(["image", path])
    else:
        cmd.extend(["fs", path])
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        if result.returncode != 0 and not result.stdout.strip():
            return None
        return json.loads(result.stdout) if result.stdout.strip() else None
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return None


def _run_grype(path: str, is_image: bool) -> Optional[dict]:
    """Ejecuta Grype con --by-cve y retorna el JSON parseado."""
    cmd = ["grype", path, "-o", "json", "--by-cve"]
    if is_image:
        # Grype acepta "docker:image" o solo "image" directamente
        pass
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        if result.returncode != 0 and not result.stdout.strip():
            return None
        return json.loads(result.stdout) if result.stdout.strip() else None
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return None


def _parse_trivy(data: dict) -> list[DepFinding]:
    """Parsea el JSON de Trivy a lista de DepFinding."""
    findings = []
    target_name = data.get("ArtifactName", "unknown")
    results = data.get("Results") or []
    for r in results:
        target = r.get("Target", target_name)
        vulns = r.get("Vulnerabilities") or []
        for v in vulns:
            findings.append(DepFinding(
                component=v.get("PkgName", ""),
                cve_id=v.get("VulnerabilityID", ""),
                severity=(v.get("Severity") or "UNKNOWN").upper(),
                installed_version=v.get("InstalledVersion", ""),
                fixed_version=v.get("FixedVersion") or "",
                cwe_id=CWE_IDS[1],  # CWE-1395
                description=(v.get("Title") or v.get("Description") or "")[:500],
                target=target,
                scanner="trivy",
                primary_url=v.get("PrimaryURL") or "",
                fix_status=v.get("Status") or "",
            ))
    return findings


def _parse_grype(data: dict) -> list[DepFinding]:
    """Parsea el JSON de Grype a lista de DepFinding."""
    findings = []
    target_name = data.get("source", {}).get("target", "unknown")
    if isinstance(target_name, dict):
        target_name = target_name.get("userInput", "unknown")
    matches = data.get("matches") or []
    for m in matches:
        art = m.get("artifact", {})
        vuln = m.get("vulnerability", {})
        fix = m.get("fix", {})
        fix_versions = fix.get("versions") or []
        fixed_ver = fix_versions[0] if fix_versions else (fix.get("state") or "")
        if fixed_ver == "wont-fix" or "won't fix" in str(fix.get("state", "")).lower():
            fixed_ver = "(won't fix)"
        findings.append(DepFinding(
            component=art.get("name", ""),
            cve_id=vuln.get("id", ""),
            severity=(vuln.get("severity") or "Unknown").upper().replace("NEGLIGIBLE", "LOW"),
            installed_version=art.get("version", ""),
            fixed_version=str(fixed_ver) if fixed_ver and fixed_ver != "wont-fix" else "",
            cwe_id=CWE_IDS[1],  # CWE-1395
            description=(vuln.get("description") or vuln.get("fix", {}).get("state", ""))[:500],
            target=target_name,
            scanner="grype",
            primary_url="",
            fix_status=fix.get("state", ""),
        ))
    return findings


def scan_dependencies(
    path: str,
    scanner: Optional[str] = None,
    is_image: bool = False,
) -> list[DepFinding]:
    """
    Escanea dependencias con Trivy o Grype.

    Args:
        path: Ruta a directorio/archivo de proyecto o nombre de imagen Docker.
        scanner: "trivy", "grype" o None (auto-detecta).
        is_image: True si path es una imagen Docker (ej. alpine:latest).

    Returns:
        Lista de DepFinding mapeados a CWE-1035/CWE-1395.
    """
    scanner = scanner or _find_scanner()
    if not scanner:
        raise RuntimeError(
            "No se encontró Trivy ni Grype. Instala uno:\n"
            "  - Trivy: https://github.com/aquasecurity/trivy\n"
            "  - Grype: https://github.com/anchore/grype"
        )
    if not is_image and not Path(path).exists():
        raise FileNotFoundError(f"La ruta no existe: {path}")

    data = None
    if scanner == "trivy":
        data = _run_trivy(path, is_image)
        if data:
            return _parse_trivy(data)
    elif scanner == "grype":
        data = _run_grype(path, is_image)
        if data:
            return _parse_grype(data)

    return []


def export_findings_to_json(findings: list[DepFinding], filepath: str) -> None:
    """Exporta los hallazgos a un archivo JSON."""
    data = [asdict(f) for f in findings]
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
