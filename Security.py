import os
import ssl
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hmac
import hashlib

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ed25519

PASTA_SEGURANCA = Path(__file__).resolve().parent
ARQUIVO_CERTIFICADO = PASTA_SEGURANCA / "servidor_cert.pem"
ARQUIVO_CHAVE_PRIVADA = PASTA_SEGURANCA / "servidor_chave.pem"

def gerar_certificado_servidor():
    chave = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072
    )

    nome = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost")
    ])

    agora = datetime.now(timezone.utc)

    certificado = (
        x509.CertificateBuilder()
        .subject_name(nome)
        .issuer_name(nome)
        .public_key(chave.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - timedelta(minutes=5))
        .not_valid_after(agora + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
            ]),
            critical=False
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True
        )
        .sign(chave, hashes.SHA256())
    )

    ARQUIVO_CHAVE_PRIVADA.write_bytes(
        chave.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    )

    ARQUIVO_CERTIFICADO.write_bytes(
        certificado.public_bytes(Encoding.PEM)
    )

    print("Novo certificado de desenvolvimento criado.")


def criar_contexto_servidor():
    gerar_certificado_servidor()

    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3

    contexto.load_cert_chain(
        certfile=str(ARQUIVO_CERTIFICADO),
        keyfile=str(ARQUIVO_CHAVE_PRIVADA)
    )
    return contexto

def criar_contexto_cliente():
    if not ARQUIVO_CERTIFICADO.exists():
        raise FileNotFoundError(
            "Certificado ausente. Copie servidor_cert.pem"
            "do servidor para a pasta do cliente."
        )
    contexto = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH,
        cafile=str(ARQUIVO_CERTIFICADO)
    )
    contexto.minimum_version = ssl.TLSVersion.TLSv1_3
    return contexto

def proteger_socket_cliente(sock):
    contexto = criar_contexto_cliente()

    return contexto.wrap_socket(
        sock,
        server_hostname="localhost"
    )

def proteger_socket_servidor(sock, contexto):

    return contexto.wrap_socket(
        sock,
        server_side=True
    )

def gerar_chaves_dh():

    chave_privada = x25519.X25519PrivateKey.generate()
    chave_publica = chave_privada.public_key()

    return chave_privada, chave_publica

def serializar_chave_publica(chave_publica):
    return chave_publica.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)

def carregar_chave_publica(chave_bytes):
    return x25519.X25519PublicKey.from_public_bytes(chave_bytes)

def derivar_chave_sessao(chave_privada, chave_publica_remota, salt):

    segredo_compartilhado = chave_privada.exchange(chave_publica_remota)

    chave = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"chat-e2ee-aes-256"
    ).derive(segredo_compartilhado)

    return chave

def derivar_chaves_mensagem(chave_privada, chave_publica_remota, salt):

    segredo_compartilhado = chave_privada.exchange(chave_publica_remota)

    chaves = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=salt,
        info=b"chat-e2ee-aes256-hmac-sha256-v1"
    ).derive(segredo_compartilhado)

    chave_aes = chaves[:32]
    chave_hmac = chaves[32:]

    return chave_aes, chave_hmac

def criptografar_mensagem(chave, mensagem):

    aes = AESGCM(chave)
    nonce = os.urandom(12)
    mensagem_bytes = mensagem.encode('utf-8')

    mensagem_cifrada = aes.encrypt(
        nonce,
        mensagem_bytes,
        None
    )
    return nonce, mensagem_cifrada

def descriptografar_mensagem(chave, nonce, mensagem_cifrada):

    aes = AESGCM(chave)

    mensagem_original = aes.decrypt(
        nonce,
        mensagem_cifrada,
        None
    )
    return mensagem_original.decode('utf-8')

def gerar_chaves_identidade():
    chave_privada = x25519.X25519PrivateKey.generate()
    chave_publica = chave_privada.public_key()

    return chave_privada, chave_publica

def salvar_chave_privada(chave_privada, arquivo, senha):
    dados = chave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            senha.encode("utf-8")
        )
    )

    arquivo.parent.mkdir(parents=True, exist_ok=True)
    arquivo.write_bytes(dados)

def carregar_chave_privada(arquivo, senha):
    dados = arquivo.read_bytes()

    return serialization.load_pem_private_key(
        dados,
        password=senha.encode("utf-8")
    )

def obter_chave_publica_identidade(chave_privada):
    return serializar_chave_publica(chave_privada.public_key())


def criptografar_mensagem_identidade(chave_publica_destinatario, mensagem):
    chave_privada_temp, chave_publica_temp = gerar_chaves_dh()
    salt = os.urandom(16)

    chave_aes, chave_hmac = derivar_chaves_mensagem(
        chave_privada_temp,
        chave_publica_destinatario,
        salt
    )

    nonce, mensagem_cifrada = criptografar_mensagem(chave_aes, mensagem)

    chave_publica_bytes = serializar_chave_publica(chave_publica_temp)

    dados_autenticados = (
        chave_publica_bytes + salt + nonce + mensagem_cifrada
    )

    mac = hmac.new(
        chave_hmac,
        dados_autenticados,
        hashlib.sha256
    ).digest()

    return chave_publica_bytes, salt, nonce, mensagem_cifrada, mac

def descriptografar_mensagem_identidade(
        chave_privada_destinatario,
        chave_publica_temporaria,
        salt,
        nonce,
        mensagem_cifrada,
        mac
):
    chave_publica_temp = carregar_chave_publica(chave_publica_temporaria)

    chave_aes, chave_hmac = derivar_chaves_mensagem(
        chave_privada_destinatario,
        chave_publica_temp,
        salt
    )

    dados_autenticados = (
        chave_publica_temporaria + salt + nonce + mensagem_cifrada
    )

    mac_esperado = hmac.new(
        chave_hmac,
        dados_autenticados,
        hashlib.sha256
    ).digest()

    if not hmac.compare_digest(mac, mac_esperado):
        raise ValueError("HMAC inválido. Mensagem descartada.")

    aes = AESGCM(chave_aes)
    mensagem_bytes = aes.decrypt(nonce, mensagem_cifrada, None)

    return mensagem_bytes.decode("utf-8")

def gerar_chaves_assinatura():
    chave_privada = ed25519.Ed25519PrivateKey.generate()
    chave_publica = chave_privada.public_key()

    return chave_privada, chave_publica

def serializar_chave_publica_assinatura(chave_publica):
    return chave_publica.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

def assinar_mensagem(chave_privada, dados):
    return chave_privada.sign(dados)

def verificar_assinatura(chave_publica, dados, assinatura):
    try:
        chave_publica.verify(assinatura, dados)
        return True
    except Exception:
        return False

def carregar_chave_publica_assinatura(chave_bytes):
    return ed25519.Ed25519PublicKey.from_public_bytes(chave_bytes)

