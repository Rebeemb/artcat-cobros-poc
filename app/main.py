"""Artcat — microservicio de cobros a comercios (prueba de concepto L13).

Demuestra controles de la arquitectura target (L12):
- Autorización a nivel de objeto (mitiga T11 / OWASP API1:2023 BOLA): un comercio solo
  puede ver sus propios cobros.
- Respuestas mínimas y enmascaradas (mitiga T12 / OWASP API3:2023).
- Encabezados de seguridad HTTP (hallazgos típicos del DAST).

Los datos y los tokens son ficticios y viven en memoria: no hay datos reales.
"""
import hmac
import os

from flask import Flask, abort, g, jsonify, request

app = Flask(__name__)

# Tokens de demostración. En la arquitectura target el token lo emite el servidor OAuth 2.0
# y lo valida API Gateway; aquí se simula para la prueba de concepto.
TOKENS = {
    os.environ.get("DEMO_TOKEN_COMERCIO_A", "demo-token-comercio-a"): "COM-001",
    os.environ.get("DEMO_TOKEN_COMERCIO_B", "demo-token-comercio-b"): "COM-002",
}

# Cobros ficticios: cada cobro pertenece a un comercio.
CHARGES = {
    "chg_7f3a9c": {"merchant_id": "COM-001", "amount_mxn": 350.00, "status": "pagado",
                   "payer_phone": "5512345678"},
    "chg_b81e44": {"merchant_id": "COM-002", "amount_mxn": 1299.90, "status": "pendiente",
                   "payer_phone": "5587654321"},
}


def _mask(phone: str) -> str:
    return "******" + phone[-4:]


@app.before_request
def authenticate():
    if request.path == "/health":
        return None
    header = request.headers.get("Authorization", "")
    token = header.removeprefix("Bearer ").strip()
    for known, merchant in TOKENS.items():
        if token and hmac.compare_digest(token, known):
            g.merchant_id = merchant
            return None
    abort(401)


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return resp


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/v1/charges/<charge_id>")
def get_charge(charge_id: str):
    charge = CHARGES.get(charge_id)
    # Control BOLA: si el cobro no existe o es de otro comercio, la respuesta es la misma (404),
    # para no revelar que el identificador existe.
    if charge is None or charge["merchant_id"] != g.merchant_id:
        abort(404)
    return jsonify(
        id=charge_id,
        amount_mxn=charge["amount_mxn"],
        status=charge["status"],
        payer_phone=_mask(charge["payer_phone"]),
    )


@app.get("/v1/charges")
def list_charges():
    own = [
        {"id": cid, "amount_mxn": c["amount_mxn"], "status": c["status"]}
        for cid, c in CHARGES.items()
        if c["merchant_id"] == g.merchant_id
    ]
    return jsonify(charges=own)


@app.errorhandler(401)
def unauthorized(_):
    return jsonify(error="no autenticado"), 401


@app.errorhandler(404)
def not_found(_):
    return jsonify(error="no encontrado"), 404


if __name__ == "__main__":  # solo para desarrollo local
    app.run(host="127.0.0.1", port=8080)
