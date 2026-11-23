# Artcat — servicio de cobros a comercios
# Buenas prácticas: imagen base mínima, multi-stage, usuario sin privilegios,
# sin herramientas de compilación en la imagen final y sistema de archivos de solo lectura en ejecución.

# ---------- Etapa 1: dependencias ----------
FROM python:3.13-slim AS deps
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY app/requirements.txt .
RUN pip install --prefix=/install -r requirements.txt

# ---------- Etapa 2: imagen final ----------
FROM python:3.13-slim
LABEL org.opencontainers.image.title="artcat-cobros" \
      org.opencontainers.image.description="PoC del servicio de cobros a comercios de Artcat" \
      org.opencontainers.image.licenses="MIT"

# Parches de seguridad del sistema base y usuario sin privilegios (UID fijo para Kubernetes)
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    # Sin gestor de paquetes en ejecución: se quitan pip, setuptools y sus dependencias internas
    && python -m pip uninstall -y pip setuptools wheel || true \
    && rm -rf /usr/local/lib/python3.13/ensurepip \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --from=deps /install /usr/local
WORKDIR /srv
COPY --chown=root:root --chmod=0444 app/main.py .

USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/health').status==200 else 1)"

# Gunicorn como servidor de producción (no el servidor de desarrollo de Flask)
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--worker-tmp-dir", "/tmp", "main:app"]
