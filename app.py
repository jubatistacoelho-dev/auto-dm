import hashlib
import hmac
import json
import os
import unicodedata

import requests
from flask import Flask, request

app = Flask(__name__)

# Variáveis de ambiente (configure no painel da hospedagem)
VERIFY_TOKEN = os.environ.get("VERIFY_TOKEN", "")   # texto que você inventa
ACCESS_TOKEN = os.environ.get("ACCESS_TOKEN", "")   # token do Instagram
IG_ID = os.environ.get("IG_ID", "")                 # ID da sua conta profissional
APP_SECRET = os.environ.get("APP_SECRET", "")       # segredo do app (opcional, recomendado)
API_VERSION = os.environ.get("API_VERSION", "v21.0")

# Guarda os comentários já respondidos (evita DM duplicada).
# Obs.: zera quando o servidor reinicia; basta para uso simples.
respondidos = set()


def normalizar(texto):
    """minúsculas e sem acentos: 'EU QUERÓ!' -> 'eu quero!'"""
    texto = unicodedata.normalize("NFKD", texto.lower())
    return "".join(c for c in texto if not unicodedata.combining(c))


def carregar_produtos():
    # Lê a cada comentário, assim você edita o arquivo sem reiniciar localmente
    with open(os.path.join(os.path.dirname(__file__), "produtos.json"), encoding="utf-8") as f:
        return json.load(f)


def achar_mensagem(media_id, comentario):
    texto = normalizar(comentario)
    for p in carregar_produtos():
        if p["media_id"] not in ("*", media_id):
            continue
        for palavra in p["palavras"]:
            if normalizar(palavra) in texto:
                return p["mensagem"]
    return None


def enviar_dm(comment_id, mensagem):
    url = f"https://graph.instagram.com/{API_VERSION}/{IG_ID}/messages"
    resp = requests.post(
        url,
        headers={"Authorization": f"Bearer {ACCESS_TOKEN}"},
        json={"recipient": {"comment_id": comment_id}, "message": {"text": mensagem}},
        timeout=15,
    )
    print("Envio DM:", resp.status_code, resp.text)


def assinatura_valida(corpo, assinatura):
    if not APP_SECRET:
        return True  # sem segredo configurado, não valida
    esperado = "sha256=" + hmac.new(APP_SECRET.encode(), corpo, hashlib.sha256).hexdigest()
    return hmac.compare_digest(esperado, assinatura or "")


@app.get("/")
def home():
    return "Servidor no ar."


@app.get("/webhook")
def verificar():
    # A Meta chama isto uma vez, quando você cadastra o webhook
    if (
        request.args.get("hub.mode") == "subscribe"
        and request.args.get("hub.verify_token") == VERIFY_TOKEN
    ):
        return request.args.get("hub.challenge", ""), 200
    return "Token inválido", 403


@app.post("/webhook")
def receber():
    if not assinatura_valida(request.get_data(), request.headers.get("X-Hub-Signature-256")):
        return "Assinatura inválida", 403

    dados = request.get_json(silent=True) or {}
    for entrada in dados.get("entry", []):
        for mudanca in entrada.get("changes", []):
            if mudanca.get("field") != "comments":
                continue
            v = mudanca.get("value", {})
            comment_id = v.get("id")
            texto = v.get("text", "")
            media_id = v.get("media", {}).get("id", "")
            autor = v.get("from", {}).get("id")

            if not comment_id or comment_id in respondidos:
                continue
            if autor == entrada.get("id") or autor == IG_ID:
                continue  # ignora comentários da sua própria conta
            if v.get("parent_id"):
                continue  # ignora respostas dentro de comentários

            mensagem = achar_mensagem(media_id, texto)
            if mensagem:
                respondidos.add(comment_id)
                enviar_dm(comment_id, mensagem)

    return "ok", 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
