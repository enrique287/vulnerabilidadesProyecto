"""
CWE-477 Scanner: Detección de funciones obsoletas/deprecadas en código.
Identifica uso de APIs deprecadas que indican código sin mantenimiento activo.
"""

import re
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class ObsoleteFinding:
    """Resultado de una función obsoleta detectada."""
    file_path: str
    line_number: int
    line_content: str
    obsolete_function: str
    replacement: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    language: str


# Patrones de funciones obsoletas por lenguaje
# Formato: (patrón regex, función obsoleta, reemplazo recomendado, severidad)
OBSOLETE_PATTERNS = {
    "c": [
        (r'\bgetpw\s*\(', "getpw()", "getpwuid()", "HIGH"),
        (r'\bgets\s*\(', "gets()", "fgets() o getline()", "CRITICAL"),
        (r'\bsprintf\s*\(', "sprintf()", "snprintf()", "MEDIUM"),
        (r'\bstrcpy\s*\(', "strcpy()", "strncpy() o strlcpy()", "HIGH"),
        (r'\bstrcat\s*\(', "strcat()", "strncat() o strlcat()", "HIGH"),
        (r'\bscanf\s*\(', "scanf()", "fgets() + sscanf() o scanf_s()", "MEDIUM"),
    ],
    "java": [
        (r'\.getenv\s*\(\s*["\'](\w+)["\']\s*\)\.trim\s*\(', "getenv().trim()", "Validar null antes de trim()", "HIGH"),
        (r'new\s+String\s*\(\s*\w+\s*,\s*\w+\s*\)', "String(byte[], int)", "String(byte[], Charset) o String(byte[], String)", "MEDIUM"),
        (r'Runtime\.exec\s*\(\s*String', "Runtime.exec(String)", "Runtime.exec(String[]) para seguridad", "HIGH"),
        (r'\.stop\s*\(', "Thread.stop()", "Interruptión cooperativa", "HIGH"),
        (r'\.suspend\s*\(', "Thread.suspend()", "Alternativas con wait/notify", "HIGH"),
        (r'\.destroy\s*\(', "Thread.destroy()", "Deprecado - evitar uso", "MEDIUM"),
        (r'Date\s*\(', "Date constructors", "Calendar o java.time", "LOW"),
        (r'\.toGMTString\s*\(', "toGMTString()", "DateFormat.format()", "LOW"),
    ],
    "python": [
        (r'\breload\s*\(\s*__builtins__', "reload(__builtins__)", "importlib.reload()", "MEDIUM"),
        (r'\.has_key\s*\(', ".has_key()", "in operator", "LOW"),
        (r'apply\s*\(', "apply()", "*args, **kwargs", "LOW"),
        (r'buffer\s*\(', "buffer()", "memoryview()", "MEDIUM"),
        (r'unicode\s*\(', "unicode()", "str() en Python 3", "MEDIUM"),
        (r'xrange\s*\(', "xrange()", "range() en Python 3", "LOW"),
        (r'raw_input\s*\(', "raw_input()", "input() en Python 3", "MEDIUM"),
        (r'execfile\s*\(', "execfile()", "exec(open().read())", "MEDIUM"),
        (r'cmp\s*\(', "cmp()", "operator o comparación directa", "LOW"),
        (r'dict\.iteritems\s*\(', ".iteritems()", ".items()", "LOW"),
        (r'dict\.iterkeys\s*\(', ".iterkeys()", ".keys()", "LOW"),
        (r'dict\.itervalues\s*\(', ".itervalues()", ".values()", "LOW"),
    ],
    "javascript": [
        (r'escape\s*\(', "escape()", "encodeURIComponent()", "MEDIUM"),
        (r'unescape\s*\(', "unescape()", "decodeURIComponent()", "MEDIUM"),
        (r'document\.write\s*\(', "document.write()", "DOM manipulation", "LOW"),
        (r'\.substr\s*\(', ".substr()", ".substring() o .slice()", "LOW"),
        (r'with\s*\(', "with statement", "Variable local o destructuring", "MEDIUM"),
    ],
    "php": [
        (r'\bmysql_query\s*\(', "mysql_query()", "mysqli o PDO", "CRITICAL"),
        (r'\bmysql_connect\s*\(', "mysql_connect()", "mysqli_connect() o PDO", "CRITICAL"),
        (r'\bmysql_select_db\s*\(', "mysql_select_db()", "mysqli", "CRITICAL"),
        (r'\bereg\s*\(', "ereg()", "preg_match()", "MEDIUM"),
        (r'\beregi\s*\(', "eregi()", "preg_match() con i flag", "MEDIUM"),
        (r'\bsplit\s*\(', "split()", "explode() o preg_split()", "MEDIUM"),
        (r'\bmcrypt_\w+\s*\(', "mcrypt_*()", "openssl_*()", "HIGH"),
    ],
}


def detect_language(file_path: str) -> Optional[str]:
    """Detecta el lenguaje del archivo por extensión."""
    ext_map = {
        ".c": "c", ".h": "c",
        ".java": "java",
        ".py": "python",
        ".js": "javascript", ".ts": "javascript", ".mjs": "javascript",
        ".php": "php",
    }
    ext = Path(file_path).suffix.lower()
    return ext_map.get(ext)


def scan_file(file_path: str, content: str) -> list[ObsoleteFinding]:
    """Escanea un archivo en busca de funciones obsoletas."""
    findings = []
    language = detect_language(file_path)

    if not language or language not in OBSOLETE_PATTERNS:
        return findings

    for pattern, func_name, replacement, severity in OBSOLETE_PATTERNS[language]:
        for match in re.finditer(pattern, content, re.IGNORECASE):
            line_num = content[:match.start()].count('\n') + 1
            line_content = content.split('\n')[line_num - 1].strip()

            findings.append(ObsoleteFinding(
                file_path=file_path,
                line_number=line_num,
                line_content=line_content[:100] + ("..." if len(line_content) > 100 else ""),
                obsolete_function=func_name,
                replacement=replacement,
                severity=severity,
                language=language,
            ))

    return findings


def scan_directory(directory: str, extensions: Optional[list[str]] = None) -> list[ObsoleteFinding]:
    """Escanea un directorio recursivamente."""
    all_findings = []
    ext_set = set(extensions or [".c", ".h", ".java", ".py", ".js", ".ts", ".php"])

    for root, _, files in os.walk(directory):
        for file in files:
            path = Path(root) / file
            if path.suffix.lower() in ext_set:
                try:
                    content = path.read_text(encoding="utf-8", errors="ignore")
                    findings = scan_file(str(path), content)
                    all_findings.extend(findings)
                except Exception:
                    pass

    return all_findings
