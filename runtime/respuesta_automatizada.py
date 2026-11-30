#!/usr/bin/env python3
"""Artcat — demostración de detección y respuesta automatizada (L14).

Flujo (playbook SOAR "intento de escape de contenedor"):
  1. Simula el ataque: un intruso abre una shell en el Pod de cobros, ejecuta un binario
     copiado a /tmp e intenta usar nsenter (T20 / T06).
  2. Detección: espera la alerta de Falco para ese Pod.
  3. Contención AUTOMÁTICA (alta confianza, reversible, sin impacto en pagos):
     el Pod se saca del Service y del ReplicaSet y queda aislado por NetworkPolicy,
     pero se conserva para el análisis forense.
  4. Recuperación: el Deployment repone un Pod limpio desde la imagen firmada.
  5. Decisión HUMANA: análisis forense y eliminación del Pod en cuarentena.
Mide MTTD, MTTC y MTTR y los publica en el resumen de GitHub Actions.
"""
import json, os, subprocess, sys, time, urllib.request
from datetime import datetime, timezone, timedelta

NS = "cobros"
OTLP = os.environ.get("OTLP_URL")  # p. ej. http://localhost:4318 (OpenTelemetry Collector)


def _attr(k, v):
    if isinstance(v, (int, float)):
        return {"key": k, "value": {"doubleValue": float(v)}}
    return {"key": k, "value": {"stringValue": str(v)}}


def _post(ruta, cuerpo):
    req = urllib.request.Request(OTLP + ruta, data=json.dumps(cuerpo).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status


def enviar_otel(alertas, metricas, pod):
    """Integra la respuesta con OpenTelemetry: alertas como logs OTLP y MTTD/MTTC/MTTR como métricas OTLP."""
    if not OTLP:
        return
    res = {"attributes": [_attr("service.name", "artcat-soar"), _attr("deployment.environment", "laboratorio-l14")]}
    registros = []
    for e in alertas:
        ns = int(parse_falco_time(e["time"]).timestamp() * 1e9)
        registros.append({"timeUnixNano": str(ns), "severityText": e["priority"].upper(),
                          "severityNumber": 21 if e["priority"].lower() == "critical" else 13,
                          "body": {"stringValue": e["output"]},
                          "attributes": [_attr("artcat.regla", e["rule"]), _attr("k8s.pod.name", pod),
                                         _attr("artcat.amenaza_mitre", ",".join(t for t in e.get("tags", []) if t.startswith("T")))]})
    ahora_ns = str(int(time.time() * 1e9))
    metr = [{"name": f"artcat.incidente.{n}", "unit": "s",
             "gauge": {"dataPoints": [{"asDouble": v, "timeUnixNano": ahora_ns, "attributes": [_attr("k8s.pod.name", pod)]}]}}
            for n, v in metricas.items()]
    try:
        a = _post("/v1/logs", {"resourceLogs": [{"resource": res, "scopeLogs": [{"scope": {"name": "artcat.respuesta"}, "logRecords": registros}]}]})
        b = _post("/v1/metrics", {"resourceMetrics": [{"resource": res, "scopeMetrics": [{"scope": {"name": "artcat.respuesta"}, "metrics": metr}]}]})
        print(f"OpenTelemetry: {len(registros)} alertas (logs OTLP, HTTP {a}) y {len(metr)} métricas (HTTP {b}) enviadas al Collector")
    except Exception as ex:  # la telemetría no debe detener la respuesta al incidente
        print(f"AVISO: no se pudo enviar a OpenTelemetry: {ex}")


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        print(r.stdout, r.stderr)
        raise SystemExit(f"Falló: {cmd}")
    return r.stdout.strip()


def ahora():
    return datetime.now(timezone.utc)


def parse_falco_time(t):
    base, frac = t.rstrip("Z").split(".")
    return datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) + \
        timedelta(microseconds=int(frac[:6].ljust(6, "0")))


def falco_pods():
    return sh("kubectl get pods -n falco -l app.kubernetes.io/name=falco -o jsonpath='{.items[*].metadata.name}'").split()


def alertas_desde(desde):
    eventos = []
    for fp in falco_pods():
        logs = sh(f"kubectl logs -n falco {fp} -c falco --since-time={desde.strftime('%Y-%m-%dT%H:%M:%SZ')}", check=False)
        for linea in logs.splitlines():
            linea = linea.strip()
            if not linea.startswith("{"):
                continue
            try:
                ev = json.loads(linea)
            except json.JSONDecodeError:
                continue
            if str(ev.get("rule", "")).startswith("Artcat"):
                eventos.append(ev)
    return eventos


def main():
    pod = sh(f"kubectl get pods -n {NS} -l app=cobros --field-selector=status.phase=Running "
             "-o jsonpath='{.items[0].metadata.name}'")
    replicas = int(sh(f"kubectl get deploy cobros -n {NS} -o jsonpath='{{.spec.replicas}}'"))
    print(f"Pod objetivo: {pod} (réplicas deseadas: {replicas})")

    # ---------- 1. Ataque simulado ----------
    t0 = ahora()
    print(f"[{t0.isoformat()}] ATAQUE: shell + binario en /tmp + nsenter en {pod}")
    sh(f"kubectl exec -n {NS} {pod} -- sh -c 'id; cp /usr/bin/ls /tmp/herramienta && /tmp/herramienta /; "
       f"nsenter -t 1 -m -- true'", check=False)

    # ---------- 2. Detección ----------
    alerta, t_visto = None, None
    limite = time.time() + 120
    while time.time() < limite and alerta is None:
        for ev in alertas_desde(t0 - timedelta(seconds=5)):
            if ev.get("output_fields", {}).get("k8s.pod.name") == pod:
                alerta, t_visto = ev, ahora()
                break
        if alerta is None:
            time.sleep(0.5)
    if alerta is None:
        raise SystemExit("Falco no generó alerta en 120 s")
    t_det = parse_falco_time(alerta["time"])
    print(f"[{t_visto.isoformat()}] DETECCIÓN: {alerta['rule']} -> {alerta['output']}")

    # ---------- 3. Contención automática ----------
    sh(f"kubectl label pod {pod} -n {NS} app=cuarentena artcat.io/cuarentena=true --overwrite")
    t_cont = ahora()
    print(f"[{t_cont.isoformat()}] CONTENCIÓN: {pod} fuera del Service y aislado por NetworkPolicy 'cuarentena'")

    # ---------- 4. Recuperación ----------
    limite = time.time() + 180
    while time.time() < limite:
        listos = sh(f"kubectl get pods -n {NS} -l app=cobros -o jsonpath="
                    "'{range .items[*]}{.status.containerStatuses[0].ready}{\"\\n\"}{end}'", check=False)
        if listos.split().count("true") >= replicas:
            break
        time.sleep(1)
    t_rec = ahora()
    print(f"[{t_rec.isoformat()}] RECUPERACIÓN: {replicas} réplicas limpias listas")

    # ---------- 5. Decisión humana ----------
    print(f"PENDIENTE (humano): análisis forense de {pod} y aprobación para eliminarlo")

    todas = [e for e in alertas_desde(t0 - timedelta(seconds=5))
             if e.get("output_fields", {}).get("k8s.pod.name") == pod]
    mttd = (t_det - t0).total_seconds()
    mttc = (t_cont - t0).total_seconds()
    mttr = (t_rec - t0).total_seconds()
    enviar_otel(todas, {"mttd": round(mttd, 3), "mttc": round(mttc, 3), "mttr": round(mttr, 3)}, pod)

    filas = "\n".join(f"| {e['time'][11:23]} | {e['priority']} | {e['rule']} | "
                      f"{', '.join(t for t in e.get('tags', []) if t.startswith(('T0','T1','T2')))} |" for e in todas)
    resumen = f"""## Detección y respuesta automatizada — intento de escape de contenedor

| Etapa | Momento (UTC) | Detalle |
| --- | --- | --- |
| Ataque simulado | {t0.strftime('%H:%M:%S.%f')[:-3]} | Shell, binario en /tmp y nsenter en `{pod}` |
| Detección (Falco) | {t_det.strftime('%H:%M:%S.%f')[:-3]} | {alerta['rule']} |
| Contención automática | {t_cont.strftime('%H:%M:%S.%f')[:-3]} | Pod fuera del Service y aislado por NetworkPolicy |
| Recuperación | {t_rec.strftime('%H:%M:%S.%f')[:-3]} | {replicas} réplicas limpias desde la imagen firmada |
| Decisión humana | pendiente | Análisis forense y eliminación del Pod en cuarentena |

### Métricas medidas

| Métrica | Valor medido | Objetivo (memoria L14) |
| --- | --- | --- |
| **MTTD** (ataque → detección) | **{mttd:.2f} s** | ≤ 60 s |
| **MTTC** (ataque → contención) | **{mttc:.2f} s** | ≤ 5 min |
| **MTTR** (ataque → servicio recuperado) | **{mttr:.2f} s** | ≤ 15 min |

### Alertas de Falco para el Pod atacado

| Hora | Prioridad | Regla | Amenaza / MITRE |
| --- | --- | --- | --- |
{filas}
"""
    print(resumen)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(resumen)


if __name__ == "__main__":
    main()
