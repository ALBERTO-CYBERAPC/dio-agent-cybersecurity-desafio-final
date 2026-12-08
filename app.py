import base64
import binascii
import hashlib
import hmac
import secrets
import sqlite3


_ITERACOES_PBKDF2 = 600_000
_PREFIXO_HASH = "pbkdf2_sha256"


def gerar_hash_senha(senha):
    """Gera um hash PBKDF2-SHA256 com salt aleatório para armazenar no banco."""
    if not isinstance(senha, str) or not senha:
        raise ValueError("A senha deve ser um texto não vazio.")

    salt = secrets.token_bytes(16)
    derivacao = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERACOES_PBKDF2
    )
    salt_codificado = base64.b64encode(salt).decode("ascii")
    derivacao_codificada = base64.b64encode(derivacao).decode("ascii")
    return (
        f"{_PREFIXO_HASH}${_ITERACOES_PBKDF2}$"
        f"{salt_codificado}${derivacao_codificada}"
    )


def verificar_senha(senha, hash_armazenado):
    """Valida uma senha contra o hash PBKDF2 armazenado no banco."""
    if not isinstance(senha, str) or not isinstance(hash_armazenado, str):
        return False

    try:
        algoritmo, iteracoes, salt_codificado, derivacao_codificada = (
            hash_armazenado.split("$")
        )
        if algoritmo != _PREFIXO_HASH or int(iteracoes) != _ITERACOES_PBKDF2:
            return False

        salt = base64.b64decode(salt_codificado, validate=True)
        derivacao_armazenada = base64.b64decode(
            derivacao_codificada, validate=True
        )
        derivacao_calculada = hashlib.pbkdf2_hmac(
            "sha256", senha.encode("utf-8"), salt, _ITERACOES_PBKDF2
        )
    except (ValueError, TypeError, binascii.Error):
        return False

    return hmac.compare_digest(derivacao_calculada, derivacao_armazenada)


def fazer_login(usuario, senha):
    conexao = sqlite3.connect("banco_de_dados.db")
    try:
        cursor = conexao.cursor()
        cursor.execute(
            "SELECT password FROM usuarios WHERE username = ? LIMIT 1",
            (usuario,),
        )
        resultado = cursor.fetchone()
    finally:
        conexao.close()

    if resultado and verificar_senha(senha, resultado[0]):
        return "Acesso Permitido!"
    return "Acesso Negado."