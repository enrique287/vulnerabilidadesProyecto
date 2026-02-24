# CWE-CVE Tool

Herramienta para identificar vulnerabilidades en código y dependencias: **CWE-477** (funciones obsoletas), **CWE-1035/CWE-1395** (dependencias vulnerables) y **gestión de CVEs**.

---

## Requisitos

- **Python 3.10+**
- Para el comando `deps`: [Trivy](https://github.com/aquasecurity/trivy) o [Grype](https://github.com/anchore/grype) instalado

---

## Instalación

```bash
cd cwe-cve-tool
```

No hace falta instalar paquetes adicionales; usa solo la biblioteca estándar de Python.

---

## Uso

### 1. Escanear código (CWE-477 – funciones obsoletas)

Detecta funciones deprecadas en C, Java, Python, JavaScript y PHP.

```bash
# Directorio actual
python main.py scan

# Directorio concreto
python main.py scan C:\ruta\a\tu\proyecto

# Un archivo
python main.py scan ejemplo_obsoleto.c
```

### 2. Analizar dependencias (CWE-1035, CWE-1395)

Usa Trivy o Grype para detectar dependencias vulnerables. Necesitas tener Trivy o Grype instalado.

**Nota:** Para directorios, Trivy/Grype requieren archivos de lock (`package-lock.json`, `poetry.lock`, `Pipfile.lock`, etc.) o SBOM. Imágenes como `alpine:latest` pueden no tener CVEs; prueba con `node:14-alpine` para ver resultados.

```bash
# Escanear el directorio actual (requirements.txt, package.json, etc.)
python main.py deps

# Escanear otra ruta
python main.py deps C:\ruta\a\tu\proyecto

# Escanear imagen Docker
python main.py deps alpine:latest --image

# Elegir scanner explícitamente
python main.py deps . --scanner trivy
python main.py deps . --scanner grype

# Exportar resultado a JSON
python main.py deps . --export reporte-deps.json
```

### 3. Buscar CVEs en NVD

Consulta la base NVD de NIST.

```bash
# Por CVE ID
python main.py cve --id CVE-2024-21626

# Por CWE
python main.py cve --cwe CWE-477

# Por palabra clave
python main.py cve --keyword openssl --limit 5

# Filtrar por severidad
python main.py cve --keyword linux --severity CRITICAL

# Exportar a JSON
python main.py cve --cwe CWE-477 --export reporte-cve.json
```

**API key NVD (opcional):**  
Sin clave: 5 peticiones / 30 s. Con clave: 50 peticiones / 30 s.

```bash
python main.py cve --keyword mysql --api-key TU_API_KEY
```

Obtener API key: https://nvd.nist.gov/developers/request-an-api-key

---

## Ejemplos rápidos

```bash
# Escanear el propio proyecto
python main.py scan .

# Analizar dependencias del proyecto (necesita package-lock.json, poetry.lock, etc.)
python main.py deps .

# Analizar imagen Docker (node:14-alpine suele tener CVEs conocidos)
python main.py deps node:14-alpine --image

# Buscar CVEs relacionados con funciones obsoletas
python main.py cve --cwe CWE-477
```

El proyecto incluye `ejemplo_obsoleto.c` y `ejemplo_obsoleto.py` para probar el escáner CWE-477.

---

## Ayuda por comando

```bash
python main.py --help
python main.py scan --help
python main.py deps --help
python main.py cve --help
```

---

## Estructura del proyecto

```
cwe-cve-tool/
├── main.py           # CLI principal
├── cwe477_scanner.py # Detector de funciones obsoletas (CWE-477)
├── deps_scanner.py   # Análisis de dependencias Trivy/Grype (CWE-1035, CWE-1395)
├── cve_manager.py    # Consulta de CVEs en NVD
├── ejemplo_obsoleto.c
├── ejemplo_obsoleto.py
├── requirements.txt
└── README.md
```

---

## Referencias

| Recurso | Enlace |
|---------|--------|
| CWE-477 | [Use of Obsolete Function](https://cwe.mitre.org/data/definitions/477.html) |
| CWE-1035 | [OWASP A9 - Components with Known Vulnerabilities](https://cwe.mitre.org/data/definitions/1035.html) |
| CWE-1395 | [Vulnerable Third-Party Component](https://cwe.mitre.org/data/definitions/1395.html) |
| NVD API | [NIST](https://nvd.nist.gov/developers) |
| Trivy | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) |
| Grype | [anchore/grype](https://github.com/anchore/grype) |
