"""Pruebas de seguridad automatizadas: se ejecutan en el pipeline en cada cambio."""
import pytest

from main import app

TOKEN_A = "Bearer demo-token-comercio-a"
TOKEN_B = "Bearer demo-token-comercio-b"


@pytest.fixture()
def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_sin_token_es_rechazado(client):
    assert client.get("/v1/charges/chg_7f3a9c").status_code == 401


def test_comercio_ve_su_propio_cobro(client):
    r = client.get("/v1/charges/chg_7f3a9c", headers={"Authorization": TOKEN_A})
    assert r.status_code == 200
    assert r.get_json()["id"] == "chg_7f3a9c"


def test_bola_comercio_no_ve_cobro_ajeno(client):
    """T11 / OWASP API1:2023: el comercio A pide un cobro del comercio B."""
    r = client.get("/v1/charges/chg_b81e44", headers={"Authorization": TOKEN_A})
    assert r.status_code == 404


def test_cobro_ajeno_y_cobro_inexistente_responden_igual(client):
    ajeno = client.get("/v1/charges/chg_b81e44", headers={"Authorization": TOKEN_A})
    inexistente = client.get("/v1/charges/chg_000000", headers={"Authorization": TOKEN_A})
    assert ajeno.status_code == inexistente.status_code
    assert ajeno.get_json() == inexistente.get_json()


def test_listado_solo_incluye_cobros_propios(client):
    r = client.get("/v1/charges", headers={"Authorization": TOKEN_B})
    ids = [c["id"] for c in r.get_json()["charges"]]
    assert ids == ["chg_b81e44"]


def test_telefono_enmascarado(client):
    """T12 / OWASP API3:2023: la respuesta no expone el dato completo."""
    r = client.get("/v1/charges/chg_7f3a9c", headers={"Authorization": TOKEN_A})
    assert r.get_json()["payer_phone"] == "******5678"


def test_encabezados_de_seguridad(client):
    r = client.get("/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'none'" in r.headers["Content-Security-Policy"]
