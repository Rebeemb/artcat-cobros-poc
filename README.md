# Artcat — PoC del servicio de cobros a comercios (L13)

Prueba de concepto del proyecto integrador de **Desarrollo, Seguridad y Operaciones** (Maestría en Ciberseguridad, Universidad La Salle México). Materializa la fase 1 de la arquitectura target diseñada en la L12 para **Artcat**, un grupo fintech mexicano ficticio.

> Todos los datos, tokens y nombres de recursos son ficticios. La infraestructura de Terraform se valida y escanea, pero no se despliega en una cuenta real.

## Contenido

| Carpeta | Qué contiene | Amenazas del threat model (L12) que atiende |
| --- | --- | --- |
| `app/` | Microservicio de cobros (Flask) con autorización a nivel de objeto y pruebas de seguridad | T11 (BOLA), T12 (exposición de datos) |
| `Dockerfile` | Imagen multi-stage, sin root, con parches del sistema base | T06, T20 |
| `terraform/` | Bucket cifrado para documentos KYC, llave KMS y grupo de seguridad | T13, T19 |
| `k8s/` | Deployment con securityContext restrictivo, NetworkPolicy, RBAC y secretos externos | T15, T18, T19, T20 |
| `policies/kyverno/` | Política de Kyverno (compliance as code) y sus casos de prueba | T06, T16, T20 |
| `.github/workflows/devsecops.yml` | Pipeline CI/CD seguro | T06, T11, T19 |

## Pipeline

1. Pruebas de seguridad (incluye la prueba de BOLA)
2. Escaneo de secretos — Gitleaks
3. SAST — Semgrep
4. SCA de dependencias — Trivy
5. IaC — Terraform validate + Checkov
6. Compliance as code — Kyverno CLI
7. Build, escaneo de imagen (Trivy), SBOM (Syft: CycloneDX y SPDX) y firma keyless con Cosign
8. DAST — OWASP ZAP baseline

Si cualquier etapa de las 1 a 6 falla, la imagen no se construye ni se publica.
