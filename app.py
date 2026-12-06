import hashlib
import hmac
import json
import os
import random
import re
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
API_HOST = os.environ.get("API_HOST", "graph.facebook.com")  # login unificado usa graph.facebook.com
APP_ID = os.environ.get("APP_ID", "")                # ID do app na Meta (só para gerar o token)
REDIRECT_URI = os.environ.get("REDIRECT_URI", "")    # https://SEU-APP.onrender.com/callback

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
            if re.search(r"\b" + re.escape(normalizar(palavra)) + r"\b", texto):
                return montar_mensagem(p)
    return None


def montar_mensagem(p):
    """Usa o arquivo de texto (se houver) ou o campo 'mensagem'."""
    if "arquivo" in p:
        caminho = os.path.join(os.path.dirname(__file__), p["arquivo"])
        with open(caminho, encoding="utf-8") as f:
            texto = f.read().strip()
    else:
        texto = p["mensagem"]
    tamanho = len(texto.encode("utf-8"))
    if tamanho > 1000:
        print(f"AVISO: a mensagem tem {tamanho} bytes e o limite é 1000. O envio pode falhar.")
    return texto


def enviar_dm(comment_id, mensagem):
    url = f"https://{API_HOST}/{API_VERSION}/{IG_ID}/messages"
    resp = requests.post(
        url,
        headers={"Authorization": f"Bearer {ACCESS_TOKEN}"},
        json={"recipient": {"comment_id": comment_id}, "message": {"text": mensagem}},
        timeout=15,
    )
    print("Envio DM:", resp.status_code, resp.text)
    return resp.ok


def responder_publico(comment_id):
    """Responde publicamente ao comentário. Texto em resposta_publica.txt
    (uma frase por linha; havendo várias, o robô escolhe uma ao acaso)."""
    caminho = os.path.join(os.path.dirname(__file__), "resposta_publica.txt")
    if not os.path.exists(caminho):
        return
    with open(caminho, encoding="utf-8") as f:
        frases = [linha.strip() for linha in f if linha.strip()]
    if not frases:
        return
    resp = requests.post(
        f"https://{API_HOST}/{API_VERSION}/{comment_id}/replies",
        headers={"Authorization": f"Bearer {ACCESS_TOKEN}"},
        json={"message": random.choice(frases)},
        timeout=15,
    )
    print("Resposta pública:", resp.status_code, resp.text)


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
    print("WEBHOOK CHEGOU:", request.get_data()[:600])
    if not assinatura_valida(request.get_data(), request.headers.get("X-Hub-Signature-256")):
        print("ERRO: assinatura inválida. Confira o APP_SECRET no Render.")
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
                print("Ignorado: comentário repetido ou sem ID")
                continue
            if autor == entrada.get("id") or autor == IG_ID:
                print("Ignorado: comentário da própria conta do post")
                continue
            if v.get("parent_id"):
                print("Ignorado: é resposta dentro de outro comentário")
                continue

            mensagem = achar_mensagem(media_id, texto)
            if mensagem:
                respondidos.add(comment_id)
                if enviar_dm(comment_id, mensagem):
                    responder_publico(comment_id)
            else:
                print(f"Ignorado: nenhuma palavra-chave no comentário {texto!r}")

    return "ok", 200


@app.get("/callback")
def callback():
    """A Meta manda você para cá depois do login. Troca o código pelo token
    e escreve o token nos LOGS do Render (não aparece na tela)."""
    code = request.args.get("code")
    if not code:
        return "Faltou o código de login.", 400
    resp = requests.get(
        f"https://{API_HOST}/{API_VERSION}/oauth/access_token",
        params={
            "client_id": APP_ID,
            "client_secret": APP_SECRET,
            "redirect_uri": REDIRECT_URI,
            "code": code,
        },
        timeout=15,
    )
    print("RESPOSTA DO TOKEN:", resp.status_code, resp.text)
    return "Pronto. Abra os Logs do Render para copiar o token.", 200


@app.get("/assinar")
def assinar():
    """Abra /assinar?chave=SEU_VERIFY_TOKEN uma vez, para a Meta passar a
    avisar este servidor sobre novos comentários."""
    if not VERIFY_TOKEN or request.args.get("chave") != VERIFY_TOKEN:
        return "Não autorizado", 403
    resp = requests.post(
        f"https://{API_HOST}/{API_VERSION}/{IG_ID}/subscribed_apps",
        headers={"Authorization": f"Bearer {ACCESS_TOKEN}"},
        params={"subscribed_fields": "comments"},
        timeout=15,
    )
    return resp.text, resp.status_code


@app.get("/midias")
def midias():
    """Abra /midias?chave=SEU_VERIFY_TOKEN para ver o número (ID) de cada post."""
    if not VERIFY_TOKEN or request.args.get("chave") != VERIFY_TOKEN:
        return "Não autorizado", 403
    resp = requests.get(
        f"https://{API_HOST}/{API_VERSION}/{IG_ID}/media",
        headers={"Authorization": f"Bearer {ACCESS_TOKEN}"},
        params={"fields": "id,caption,permalink,timestamp", "limit": 25},
        timeout=15,
    )
    if resp.status_code != 200:
        return resp.text, resp.status_code
    linhas = []
    for m in resp.json().get("data", []):
        legenda = (m.get("caption") or "").replace("\n", " ")[:50]
        linhas.append(f"{m['id']} | {m.get('timestamp', '')[:10]} | {legenda} | {m.get('permalink', '')}")
    texto = "\n".join(linhas) or "Nenhum post encontrado."
    return texto, 200, {"Content-Type": "text/plain; charset=utf-8"}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
