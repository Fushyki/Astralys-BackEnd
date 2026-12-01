"""Galeria de times publicados sem conta: publicar, buscar, ler e despublicar com o token."""
import io
import json
from datetime import datetime, timedelta
from urllib.error import URLError
from urllib.parse import parse_qs

import main
import models
from database import SessionLocal

TIME = {
    "nome": "Mavuika Iansan", "author": "Davi", "version": "5.8", "members": ["Mavuika", "Iansan"],
    "resumo": {
        "dps": 100000.5, "dpr": 900000, "duration": 9, "shares": [0.75, 0.25], "actionCount": 3,
        "members": [{"character": "Mavuika", "weapon": "Sem arma", "constellation": 0, "set": "ObsidianCodex"},
                    {"character": "Iansan", "weapon": "Sem arma", "constellation": 6}],
        "sequence": [{"member": 0, "label": "Skill", "times": 1, "time": 0.5}, {"member": 1, "label": "Ataque", "times": 2}],
        "hits": [{"at": 0, "member": 0, "weight": 1, "burst": False, "letter": "E", "count": 1},
                 {"at": 0.2, "to": 1, "ticks": [0.2, 1], "member": 1, "weight": 0.1, "burst": False, "letter": "N", "count": 2}],
    },
    "dados": {"x": 1},
}


def publicar(client, **mudancas):
    r = client.post("/times", json={**TIME, **mudancas})
    assert r.status_code == 201, r.text
    return r.json()


def test_publica_sem_login_busca_le_e_remove(client):
    c = publicar(client)
    assert client.get("/times", params={"personagem": "mavuika"}).json()[0]["id"] == c["id"]
    assert client.get("/times", params={"q": "iansan"}).json()[0]["id"] == c["id"]
    assert client.get("/times", params={"personagem": "Xiangling"}).json() == []
    assert client.get("/times", params={"versao": "5.7"}).json() == []
    assert client.get(f"/times/{c['id']}").json()["dados"] == {"x": 1}
    assert "dados" not in client.get("/times").json()[0]
    assert "edit_token" not in client.get("/times").text and "hash" not in client.get(f"/times/{c['id']}").text
    assert client.delete(f"/times/{c['id']}", headers={"X-Edit-Token": "errado"}).status_code == 403
    assert client.delete(f"/times/{c['id']}", headers={"X-Edit-Token": c["edit_token"]}).status_code == 200
    assert client.get(f"/times/{c['id']}").status_code == 404


def test_valida_entrada_e_limita_publicacoes(client):
    assert client.post("/times", json={**TIME, "members": []}).status_code == 422
    assert client.post("/times", json={**TIME, "nome": "   "}).status_code == 422
    assert client.post("/times", json={**TIME, "resumo": {"a": "x" * 30000}}).status_code == 422
    main.publish_rate_limiter.history.clear()
    for _ in range(10):
        publicar(client)
    assert client.post("/times", json=TIME).status_code == 429
    main.publish_rate_limiter.history.clear()


def test_admin_remove_qualquer_time_e_so_com_token_forte(client, monkeypatch):
    c = publicar(client)
    main.admin_fail_limiter.history.clear()
    monkeypatch.setenv("ADMIN_TOKEN", "curto")
    assert client.delete(f"/times/{c['id']}", headers={"X-Admin-Token": "curto"}).status_code == 403
    forte = "a" * 40
    monkeypatch.setenv("ADMIN_TOKEN", forte)
    assert client.delete(f"/times/{c['id']}", headers={"X-Admin-Token": "b" * 40}).status_code == 403
    assert client.delete(f"/times/{c['id']}", headers={"X-Admin-Token": forte}).status_code == 200
    monkeypatch.delenv("ADMIN_TOKEN")
    c2 = publicar(client)
    assert client.delete(f"/times/{c2['id']}", headers={"X-Admin-Token": ""}).status_code == 403


def test_erro_repetido_no_codigo_bloqueia(client, monkeypatch):
    main.admin_fail_limiter.history.clear()
    monkeypatch.setenv("ADMIN_TOKEN", "x" * 32)
    c = publicar(client)
    for _ in range(5):
        assert client.delete(f"/times/{c['id']}", headers={"X-Admin-Token": "errado"}).status_code == 403
    assert client.delete(f"/times/{c['id']}", headers={"X-Admin-Token": "x" * 32}).status_code == 429
    main.admin_fail_limiter.history.clear()


def test_verificar_admin(client, monkeypatch):
    main.admin_fail_limiter.history.clear()
    monkeypatch.setenv("ADMIN_TOKEN", "x" * 32)
    assert client.get("/admin/verificar").status_code == 403
    assert client.get("/admin/verificar", headers={"X-Admin-Token": "errado"}).status_code == 403
    assert client.get("/admin/verificar", headers={"X-Admin-Token": "x" * 32}).json() == {"admin": True}
    monkeypatch.setenv("ADMIN_TOKEN", "x" * 31)  # curto demais, mesmo digitado certo
    assert client.get("/admin/verificar", headers={"X-Admin-Token": "x" * 31}).status_code == 403
    main.admin_fail_limiter.history.clear()


def zerar_limites_de_times():
    main.publish_rate_limiter.history.clear()
    main.report_rate_limiter.history.clear()


def test_limita_o_tamanho_do_time(client):
    zerar_limites_de_times()
    publicar(client, dados={"x": "a" * 199_000})
    assert client.post("/times", json={**TIME, "dados": {"x": "a" * 200_001}}).status_code == 422


def test_cota_diaria_da_galeria_ignora_times_antigos(client, monkeypatch):
    zerar_limites_de_times()
    assert main.MAX_TIMES_POR_DIA == 300
    antigo = publicar(client)
    with SessionLocal() as db:
        db.get(models.TimePublico, antigo["id"]).criado_em = datetime.utcnow() - timedelta(hours=25)
        db.commit()
        recentes = db.query(models.TimePublico).filter(models.TimePublico.criado_em >= datetime.utcnow() - timedelta(hours=24)).count()
    monkeypatch.setattr(main, "MAX_TIMES_POR_DIA", recentes + 1)
    publicar(client)
    r = client.post("/times", json=TIME)
    assert r.status_code == 429 and r.json()["detail"] == "A galeria recebeu muitas publicações hoje. Tente amanhã."
    zerar_limites_de_times()


def test_turnstile(client, monkeypatch):
    zerar_limites_de_times()
    pedidos = []

    def falso(url, data=None, timeout=None):
        corpo = parse_qs(data.decode())
        pedidos.append((url, corpo, timeout))
        if corpo["response"] == ["queda"]:
            raise URLError("fora do ar")
        return io.BytesIO(json.dumps({"success": corpo["response"] == ["bom"]}).encode())

    monkeypatch.setattr(main.urllib.request, "urlopen", falso)
    monkeypatch.delenv("TURNSTILE_SECRET", raising=False)
    publicar(client)  # sem segredo: não confere
    assert pedidos == []
    monkeypatch.setenv("TURNSTILE_SECRET", "segredo")
    sem = client.post("/times", json=TIME)
    assert sem.status_code == 403 and sem.json()["detail"] == "Verificação anti-robô falhou." and pedidos == []
    assert client.post("/times", json={**TIME, "turnstile_token": "ruim"}).status_code == 403
    assert client.post("/times", json={**TIME, "turnstile_token": "queda"}).status_code == 403
    c = publicar(client, turnstile_token="bom")
    url, corpo, timeout = pedidos[-1]
    assert url == "https://challenges.cloudflare.com/turnstile/v0/siteverify" and timeout == 8
    assert corpo == {"secret": ["segredo"], "response": ["bom"], "remoteip": ["testclient"]}
    assert "turnstile" not in client.get(f"/times/{c['id']}").text


def test_filtro_de_palavras(client):
    zerar_limites_de_times()
    for mudanca in ({"nome": "Time do VIADO"}, {"author": "x F.D.P fdp"}, {"nome": "só Putas"}, {"author": "Nígger"}):
        r = client.post("/times", json={**TIME, **mudanca})
        assert r.status_code == 422 and r.json()["detail"] == "Nome ou autor com termo não permitido.", mudanca
    publicar(client, nome="Disputa de reputação", author="Computador")


def test_tres_denuncias_escondem_o_time(client, monkeypatch):
    zerar_limites_de_times()
    c = publicar(client, nome="Denunciado")
    url = f"/times/{c['id']}/denunciar"

    def na_galeria():
        return c["id"] in [t["id"] for t in client.get("/times", params={"q": "denunciado"}).json()]

    for ip in ("10.0.0.1", "10.0.0.1", "10.0.0.1", "10.0.0.2"):  # o mesmo IP conta uma vez
        assert client.post(url, headers={"X-Forwarded-For": ip}).status_code == 200
    assert na_galeria() and client.get(f"/times/{c['id']}").status_code == 200
    assert client.post(url, headers={"X-Forwarded-For": "10.0.0.3"}).status_code == 200
    assert not na_galeria() and client.get(f"/times/{c['id']}").status_code == 404
    with SessionLocal() as db:
        hashes = [d.ip_hash for d in db.query(models.Denuncia).filter(models.Denuncia.time_id == c["id"])]
    assert len(hashes) == 3 and all(len(h) == 64 for h in hashes)
    forte = "a" * 40
    monkeypatch.setenv("ADMIN_TOKEN", forte)
    main.admin_fail_limiter.history.clear()
    assert client.delete(f"/times/{c['id']}", headers={"X-Admin-Token": forte}).status_code == 200


def test_denuncia_de_time_inexistente_e_limite_por_ip(client):
    zerar_limites_de_times()
    for _ in range(20):
        assert client.post("/times/nao-existe/denunciar").status_code == 404
    assert client.post("/times/nao-existe/denunciar").status_code == 429
    zerar_limites_de_times()


def com_resumo(**mudancas):
    return {**TIME, "resumo": {**TIME["resumo"], **mudancas}}


def test_resumo_validado(client):
    zerar_limites_de_times()
    golpe, passo, membro = TIME["resumo"]["hits"][0], TIME["resumo"]["sequence"][0], TIME["resumo"]["members"][0]
    ruins = {
        "tipo errado": com_resumo(dps="100000"),
        "booleano no lugar de número": com_resumo(dpr=True),
        "fração no lugar de inteiro": com_resumo(actionCount=1.5),
        "campo faltando": {**TIME, "resumo": {"dps": 1}},
        "não é objeto": {**TIME, "resumo": [1]},
        "negativo": com_resumo(dps=-1),
        "membro 4": com_resumo(hits=[{**golpe, "member": 4}]),
        "constelação 7": com_resumo(members=[{**membro, "constellation": 7}]),
        "5 shares": com_resumo(shares=[0.2] * 5),
        "5 membros": com_resumo(members=[membro] * 5),
        "31 passos": com_resumo(sequence=[passo] * 31),
        "31 ticks": com_resumo(hits=[{**golpe, "ticks": [0] * 31}]),
        "301 golpes": com_resumo(hits=[golpe] * 301),
        "texto enorme": com_resumo(sequence=[{**passo, "label": "x" * 201}]),
    }
    for nome, corpo in ruins.items():
        zerar_limites_de_times()
        assert client.post("/times", json=corpo).status_code == 422, nome
    # NaN e Infinity não são JSON padrão, mas o servidor os lê: têm de ser recusados (e sem erro 500 na resposta).
    for valor in ("NaN", "Infinity"):
        zerar_limites_de_times()
        corpo = json.dumps(TIME).replace("100000.5", valor)
        r = client.post("/times", content=corpo, headers={"Content-Type": "application/json"})
        assert r.status_code == 422, (valor, r.status_code)


def test_resumo_guardado_sem_campos_extras(client):
    zerar_limites_de_times()
    c = publicar(client, resumo={**TIME["resumo"], "script": "x", "members": [{**TIME["resumo"]["members"][1], "extra": 1}]})
    resumo = client.get(f"/times/{c['id']}").json()["resumo"]
    assert "script" not in resumo and resumo["members"] == [{"character": "Iansan", "weapon": "Sem arma", "constellation": 6}]
    assert resumo["hits"] == TIME["resumo"]["hits"] and resumo["sequence"] == TIME["resumo"]["sequence"]
    zerar_limites_de_times()
