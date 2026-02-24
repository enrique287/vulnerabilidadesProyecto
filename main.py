#!/usr/bin/env python3
"""
Herramienta integrada CWE-477 + CVE + Análisis de dependencias
=============================================================
Identifica funciones obsoletas (CWE-477), gestiona CVEs y analiza
dependencias vulnerables (CWE-1035, CWE-1395) con Trivy/Grype.

Uso:
  python main.py scan <directorio>     - Escanear código en busca de CWE-477
  python main.py deps <ruta>           - Analizar dependencias (Trivy/Grype)
  python main.py deps <imagen> --image - Analizar imagen Docker
  python main.py cve <CVE-ID>          - Buscar un CVE específico
  python main.py cve --cwe CWE-477     - Buscar CVEs por CWE
  python main.py cve --keyword "openssl" - Buscar por palabra clave
"""

import argparse
import os
import sys
from pathlib import Path

# Añadir el directorio del proyecto al path
sys.path.insert(0, str(Path(__file__).parent))

from cwe477_scanner import scan_directory, ObsoleteFinding
from cve_manager import search_cve, prioritize_by_risk, export_to_json, CVERecord
from deps_scanner import scan_dependencies, DepFinding, export_findings_to_json


def print_cwe477_report(findings: list[ObsoleteFinding]) -> None:
    """Imprime reporte de hallazgos CWE-477."""
    if not findings:
        print("\n✓ No se encontraron funciones obsoletas.")
        return

    print(f"\n{'='*70}")
    print(f"  REPORTE CWE-477: Funciones Obsoletas - {len(findings)} hallazgos")
    print(f"{'='*70}\n")

    by_severity = {}
    for f in findings:
        by_severity.setdefault(f.severity, []).append(f)

    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        items = by_severity.get(severity, [])
        if not items:
            continue
        print(f"\n[{severity}] ({len(items)} hallazgos)")
        print("-" * 50)
        for f in items:
            print(f"  Archivo: {f.file_path}:{f.line_number}")
            print(f"  Función: {f.obsolete_function}")
            print(f"  Reemplazo: {f.replacement}")
            print(f"  Línea: {f.line_content[:70]}...")
            print()


def print_deps_report(findings: list[DepFinding]) -> None:
    """Imprime reporte de dependencias vulnerables (CWE-1035, CWE-1395)."""
    if not findings:
        print("\n✓ No se encontraron dependencias vulnerables.")
        return

    # Ordenar por severidad
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    sorted_findings = sorted(
        findings,
        key=lambda f: (severity_order.get(f.severity, 99), f.cve_id),
    )

    print(f"\n{'='*70}")
    print(f"  REPORTE CWE-1035 / CWE-1395: Dependencias Vulnerables - {len(findings)} hallazgos")
    print(f"{'='*70}\n")

    by_severity = {}
    for f in sorted_findings:
        by_severity.setdefault(f.severity, []).append(f)

    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
        items = by_severity.get(severity, [])
        if not items:
            continue
        print(f"\n[{severity}] ({len(items)} hallazgos)")
        print("-" * 60)
        for f in items:
            print(f"  Componente:  {f.component} {f.installed_version}")
            print(f"  CVE/ID:      {f.cve_id}")
            print(f"  CWE:         {f.cwe_id}")
            print(f"  Severidad:   {f.severity}")
            print(f"  Versión fija: {f.fixed_version or '(sin fix conocido)'}")
            print(f"  Target:      {f.target}")
            if f.description:
                # Normalizar: quitar saltos de línea para una sola línea legible
                desc_clean = " ".join(f.description.split())
                desc = desc_clean[:120] + ("..." if len(desc_clean) > 120 else "")
                print(f"  Descripción: {desc}")
            if f.primary_url:
                print(f"  Referencia:  {f.primary_url}")
            print()


def print_cve_report(records: list[CVERecord]) -> None:
    """Imprime reporte de CVEs."""
    if not records:
        print("\nNo se encontraron vulnerabilidades.")
        return

    records = prioritize_by_risk(records)
    print(f"\n{'='*70}")
    print(f"  CVEs encontrados: {len(records)}")
    print(f"{'='*70}\n")

    for r in records:
        print(f"  {r.cve_id} | Severidad: {r.severity} | CVSS: {r.cvss_score}")
        print(f"  CWE: {r.cwe_id or 'N/A'}")
        print(f"  Publicado: {r.published}")
        desc_preview = r.description[:200] + "..." if len(r.description) > 200 else r.description
        print(f"  Descripción: {desc_preview}")
        if r.references:
            print(f"  Referencias: {r.references[0]}")
        print()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Herramienta CWE-477 + CVE para identificar y gestionar vulnerabilidades"
    )
    subparsers = parser.add_subparsers(dest="command", help="Comandos disponibles")

    # Comando: scan
    scan_parser = subparsers.add_parser("scan", help="Escanear código para CWE-477 (funciones obsoletas)")
    scan_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directorio o archivo a escanear (default: directorio actual)",
    )

    # Comando: deps (Trivy/Grype - CWE-1035, CWE-1395)
    deps_parser = subparsers.add_parser(
        "deps",
        help="Analizar dependencias vulnerables con Trivy o Grype (CWE-1035, CWE-1395)",
    )
    deps_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directorio de proyecto o imagen Docker a escanear",
    )
    deps_parser.add_argument(
        "--image", "-i",
        action="store_true",
        help="Tratar path como imagen Docker (ej: alpine:latest)",
    )
    deps_parser.add_argument(
        "--scanner", "-s",
        choices=["trivy", "grype"],
        help="Usar Trivy o Grype (default: auto-detecta el instalado)",
    )
    deps_parser.add_argument(
        "--export", "-e",
        help="Exportar resultados a archivo JSON",
    )

    # Comando: cve
    cve_parser = subparsers.add_parser("cve", help="Buscar y gestionar CVEs")
    cve_parser.add_argument("--id", "-i", help="CVE ID específico (ej: CVE-2024-1234)")
    cve_parser.add_argument("--cwe", "-c", help="Filtrar por CWE (ej: CWE-477)")
    cve_parser.add_argument("--keyword", "-k", help="Buscar por palabra clave")
    cve_parser.add_argument("--severity", "-s", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], help="Filtrar por severidad")
    cve_parser.add_argument("--limit", "-l", type=int, default=10, help="Máximo de resultados (default: 10)")
    cve_parser.add_argument("--export", "-e", help="Exportar resultados a archivo JSON")
    cve_parser.add_argument("--api-key", help="API key de NVD (opcional)")

    args = parser.parse_args()

    if args.command == "scan":
        path = args.path
        if not os.path.exists(path):
            print(f"Error: '{path}' no existe.")
            sys.exit(1)

        if os.path.isfile(path):
            from cwe477_scanner import scan_file
            content = Path(path).read_text(encoding="utf-8", errors="ignore")
            findings = scan_file(path, content)
        else:
            findings = scan_directory(path)

        print_cwe477_report(findings)

    elif args.command == "deps":
        path = args.path
        is_image = getattr(args, "image", False)
        if not is_image and not os.path.exists(path):
            print(f"Error: '{path}' no existe.")
            sys.exit(1)
        try:
            findings = scan_dependencies(
                path=path,
                scanner=getattr(args, "scanner", None),
                is_image=is_image,
            )
            print_deps_report(findings)
            if getattr(args, "export", None) and findings:
                export_findings_to_json(findings, args.export)
                print(f"\nResultados exportados a: {args.export}")
        except RuntimeError as e:
            print(f"Error: {e}")
            sys.exit(1)
        except FileNotFoundError as e:
            print(f"Error: {e}")
            sys.exit(1)

    elif args.command == "cve":
        if not any([args.id, args.cwe, args.keyword]):
            print("Especifica al menos: --id, --cwe o --keyword")
            cve_parser.print_help()
            sys.exit(1)

        records = search_cve(
            cve_id=args.id,
            keyword=args.keyword,
            cwe_id=args.cwe,
            severity=args.severity,
            results_per_page=args.limit,
            api_key=args.api_key,
        )

        print_cve_report(records)

        if args.export and records:
            export_to_json(records, args.export)
            print(f"\nResultados exportados a: {args.export}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
