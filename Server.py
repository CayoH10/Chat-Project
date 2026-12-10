from collections import defaultdict
from socket import SO_REUSEADDR, SOL_SOCKET, socket, AF_INET, SOCK_STREAM
import threading 
import json
import sqlite3
import hashlib
from datetime import datetime
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHash
from Security import criar_contexto_servidor, proteger_socket_servidor
import hmac

ph = PasswordHasher()
usuarios_online = {}
mensagens_pendentes = defaultdict(list)
lock = threading.Lock()

def inicializar_banco():
    conn = sqlite3.connect('usuarios.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            senha_hash TEXT NOT NULL,
            chave_publica TEXT,
            chave_publica_assinatura TEXT
        )
    ''')

    cursor.execute("""PRAGMA table_info(usuarios)""")
    colunas = [coluna[1] for coluna in cursor.fetchall()]
    if "chave_publica" not in colunas:
        cursor.execute("""
            ALTER TABLE usuarios
            ADD COLUMN chave_publica TEXT""")

    if "chave_publica_assinatura" not in colunas:
        cursor.execute("""
            ALTER TABLE usuarios
            ADD COLUMN chave_publica_assinatura TEXT
        """)

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS mensagens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            remetente TEXT NOT NULL,
            destinatario TEXT NOT NULL,
            mensagem TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            entregue INTEGER DEFAULT 0
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS trocas_chaves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            remetente TEXT NOT NULL,
            destinatario TEXT NOT NULL,
            chave_publica TEXT NOT NULL,
            salt TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()


def registrar_usuario(username, senha, chave_publica):
    conn = sqlite3.connect('usuarios.db')
    cursor = conn.cursor()

    senha_hash = ph.hash(senha)

    try:
        cursor.execute('''
            INSERT INTO usuarios (username, senha_hash, chave_publica)
            VALUES (?, ?, ?)
        ''', (username, senha_hash, chave_publica))

        conn.commit()

        return {
            "status": "ok",
            "mensagem": "Usuário registrado com sucesso!"
        }

    except sqlite3.IntegrityError:
        return {
            "status": "erro",
            "mensagem": "Usuário já existe."
        }

    except Exception as e:
        return {
            "status": "erro",
            "mensagem": f"Erro inesperado: {e}"
        }

    finally:
        conn.close()

def lidar_com_usuario(cliente_socket, endereco):
    print(f"Cliente conectado: {endereco}")
    acao = None
    usuario_autenticado = None

    try:
        dados = cliente_socket.recv(1024).decode('utf-8')
        print("Dados recebidos:", repr(dados))
        if not dados.strip():
            raise ValueError("Dados recebidos vazios.")

        requisicao = json.loads(dados)
        acao = requisicao.get("acao")
        print("Ação:", acao)

        if acao == "registrar":
            usuario = requisicao.get("username")
            senha = requisicao.get("senha")
            chave_publica = requisicao.get("chave_publica")

            resposta = registrar_usuario(usuario, senha, chave_publica)
            cliente_socket.sendall((json.dumps(resposta) + '\n').encode('utf-8'))

        
        elif acao == "listar_contatos":
            conn = sqlite3.connect('usuarios.db')
            cursor = conn.cursor()
            cursor.execute("SELECT username FROM usuarios")
            usuarios = [linha[0] for linha in cursor.fetchall()]
            conn.close()

            usuarios_status = []

            with lock:
                for u in usuarios:
                    status = "online" if u in usuarios_online else "offline"

                    usuarios_status.append({
                        "nome": u,
                        "status": status
                    })
            resposta = {
                "status": "ok",
                "usuarios": usuarios_status
            }

            cliente_socket.send((json.dumps(resposta) + '\n').encode('utf-8'))
            cliente_socket.close()

        elif acao == "enviar_mensagem":
            remetente = requisicao.get("remetente")
            destinatario = requisicao.get("destinatario")
            texto = requisicao.get("mensagem")
            timestamp = requisicao.get("timestamp")

            if destinatario in usuarios_online:
                try:
                    socket_dest = usuarios_online[destinatario]
                    mensagem_entregue = {
                        "acao": "enviar_mensagem",
                        "remetente": remetente,
                        "mensagem": texto,
                        "timestamp": timestamp
                    }
                    socket_dest.send((json.dumps(mensagem_entregue) + "\n").encode('utf-8'))
                    print(f"Mensagem enviada para {destinatario}")
                except Exception as e:
                    print(f"Erro ao entregar mensagem para {destinatario}. Salvando no banco. Erro: {e}")
                    salvar_mensagem_offline(remetente, destinatario, texto, timestamp)
            else:
                print(f"{destinatario} está offline. Armazenando mensagem no banco.")
                salvar_mensagem_offline(remetente, destinatario, texto, timestamp)

        elif acao == "login":
            usuario = requisicao.get("username")
            senha = requisicao.get("senha")

            if autenticar_usuario(usuario, senha):
                usuario_autenticado = usuario
                with lock:
                    usuarios_online[usuario] = cliente_socket

                resposta = {
                    "status": "ok",
                    "mensagem": "login bem sucedido."
                }
                cliente_socket.sendall((json.dumps(resposta) + '\n').encode('utf-8'))
                print(f"Login bem sucedido para {usuario}.")

       
                conn_chaves = sqlite3.connect('usuarios.db')
                cursor_chaves = conn_chaves.cursor()

                cursor_chaves.execute('''
                    SELECT id, remetente, chave_publica, salt
                    FROM trocas_chaves
                    WHERE destinatario = ?
                ''', (usuario,))

                trocas_pendentes = cursor_chaves.fetchall()
                conn_chaves.close()

        
                for troca in trocas_pendentes:
                    id_troca, remetente, chave_publica, salt = troca

                    pacote = {
                        "acao": "trocar_chave",
                        "id_troca": id_troca,
                        "remetente": remetente,
                        "chave_publica": chave_publica,
                        "salt": salt
                    }

                    try:
                        cliente_socket.sendall((json.dumps(pacote) + '\n').encode('utf-8'))
                        print(f"Solicitação de chave de {remetente} enviada para {usuario}.")
                    except Exception as e:
                        print(f"Falha ao enviar solicitação de chave: {e}")
                        break

        
                conn_msgs = sqlite3.connect('usuarios.db')
                cursor_msgs = conn_msgs.cursor()

                cursor_msgs.execute('''
                    SELECT id, remetente, mensagem, timestamp
                    FROM mensagens
                    WHERE destinatario = ? AND entregue = 0
                ''', (usuario,))

                pendentes = cursor_msgs.fetchall()
                conn_msgs.close()

        
                for msg in pendentes:
                    msg_id, remetente, texto, timestamp = msg

                    try:
                        pacote_armazenado = json.loads(texto)

                        pacote = {
                            "acao": "enviar_mensagem",
                            "id_mensagem": msg_id,
                            "remetente": remetente,
                            "destinatario": usuario,
                            "chave_publica_temporaria": pacote_armazenado["chave_publica_temporaria"],
                            "salt": pacote_armazenado["salt"],
                            "nonce": pacote_armazenado["nonce"],
                            "mensagem_cifrada": pacote_armazenado["mensagem_cifrada"],
                            "mac": pacote_armazenado["mac"],
                            "assinatura": pacote_armazenado["assinatura"],
                            "timestamp": timestamp
                        }

                        cliente_socket.sendall((json.dumps(pacote) + '\n').encode('utf-8'))
                        print(f"Mensagem pendente {msg_id} enviada para {usuario}.")

                    except Exception as e:
                        print(f"Falha ao entregar mensagem {msg_id}: {e}")
                        break

                print(f"{len(pendentes)} mensagens pendentes entregues para {usuario}")

        
                escutar_mensagens(cliente_socket, usuario)

        elif acao == "digitando":
            tratar_digitando(requisicao)

        elif acao == "parou_digitacao":
            tratar_parar_digitacao(requisicao)

       
    except Exception as e:
        print(f"Erro com cliente {endereco}: {e}")

    finally:
        if acao not in ["login"]:
            cliente_socket.close()
            print(f"Conexão encerrada: {endereco}")

def escutar_mensagens(cliente_socket, usuario):

    buffer = ""

    try:
        while True:

            dados = cliente_socket.recv(4096).decode('utf-8')

            if not dados:
                break

            buffer += dados

            while '\n' in buffer:

                linha, buffer = buffer.split('\n', 1)

                if linha.strip() == "":
                    continue
                try:
                    requisicao = json.loads(linha)
                except json.JSONDecodeError as e:
                    print(
                        f"[ERRO JSON] Mensagem inválida de {usuario}: "
                        f"{e} | Conteúdo: {repr(linha)}"
                    )
                    continue
                
                acao = requisicao.get("acao")

                if acao == "trocar_chave":
                    print("[DEBUG] Servidor recebeu uma solicitação de troca de chaves.")
                    remetente = usuario
                    destino = requisicao.get("destinatario")
                    chave_publica = requisicao.get("chave_publica")
                    salt = requisicao.get("salt")
                    if not remetente or not destino or destino == usuario or not chave_publica or not salt:
                        print("Solicitação de troca de chaves incompleta ou inválida.")
                        continue

                    pacote = {
                        "acao": "trocar_chave",
                        "remetente": remetente,
                        "chave_publica": chave_publica,
                        "salt": salt
                    }

                    with lock:
                        print("Usuarios online:", list(usuarios_online.keys()))
                        print("Destinatario da troca:", destino)
                        print(f"[DEBUG] Remetente: {remetente} | Destinatário: {destino}")
                        if destino in usuarios_online:
                            try:
                                destino_socket = usuarios_online[destino]
                                destino_socket.sendall((json.dumps(pacote) + '\n').encode('utf-8'))
                                print(f"Solicitação de chave encaminhada para {destino}.")
                            except Exception as e:
                                print(f"Falha ao encaminhar chave: {e}")
                        else:
                            conn = sqlite3.connect('usuarios.db')
                            cursor = conn.cursor()
                            cursor.execute('''
                                INSERT INTO trocas_chaves (
                                    remetente, destinatario, chave_publica, salt
                                )
                                VALUES (?, ?, ?, ?)
                            ''', (remetente, destino, chave_publica, salt))
                            conn.commit()
                            conn.close()
                            print(f"Solicitação de chave armazenada para {destino}")

                if acao == "resposta_chave":
                    remetente = usuario
                    destino = requisicao.get("destinatario")
                    if not destino or destino == usuario or not requisicao.get("chave_publica") or not requisicao.get("salt"):
                        print("Resposta de chave incompleta ou inválida.")
                        continue

                    pacote = {
                        "acao": "resposta_chave",
                        "remetente": remetente,
                        "chave_publica": requisicao.get("chave_publica"),
                        "salt": requisicao.get("salt")
                    }

                    with lock:
                        if destino in usuarios_online:
                            try:
                                destino_socket = usuarios_online[destino]
                                destino_socket.sendall(
                                    (json.dumps(pacote) + '\n').encode('utf-8')
                                )
                                print(f"[OK] Resposta de chave encaminhada para {destino}.")
                            except Exception as e:
                                print(f"[ERRO] Falha ao encaminhar resposta de chave: {e}")
                        else:
                            print(f"[AVISO] Desinatario {destino} está offline.")

                if acao == "enviar_mensagem":
                    remetente = usuario
                    destinatario = requisicao.get("destinatario")

                    if requisicao.get("remetente") != usuario:
                        print(f"Tentativa de falsificar remetente por {usuario}.")
                        continue
                    mensagem_cifrada = requisicao.get("mensagem_cifrada")
                    nonce = requisicao.get("nonce")
                    timestamp = requisicao.get("timestamp")
                    chave_publica_temporaria = requisicao.get("chave_publica_temporaria")
                    salt = requisicao.get("salt")
                    mac = requisicao.get("mac")
                    assinatura = requisicao.get("assinatura")

                    if not all([remetente, 
                                destinatario, 
                                nonce, 
                                mensagem_cifrada, 
                                timestamp, 
                                chave_publica_temporaria, 
                                salt, 
                                mac,
                                assinatura
                                ]):
                        print("Pacote de mensagem incompleto.")
                        continue

                    dados_cifrados = json.dumps({
                        "chave_publica_temporaria": requisicao.get("chave_publica_temporaria"),
                        "salt": requisicao.get("salt"),
                        "nonce": requisicao.get("nonce"),
                        "mensagem_cifrada": requisicao.get("mensagem_cifrada"),
                        "mac": mac,
                        "assinatura": assinatura
                    })

                    id_mensagem = salvar_mensagem_offline(remetente, destinatario, dados_cifrados, timestamp)

                    if destinatario in usuarios_online:
                        try:
                            socket_dest = usuarios_online[destinatario]

                            pacote = {
                                "acao": "enviar_mensagem",
                                "id_mensagem": id_mensagem,
                                "remetente": remetente,
                                "destinatario": destinatario,
                                "chave_publica_temporaria": chave_publica_temporaria,
                                "salt": salt,
                                "nonce": nonce,
                                "mensagem_cifrada": mensagem_cifrada,
                                "timestamp": timestamp,
                                "mac": mac,
                                "assinatura": assinatura
                            }

                            socket_dest.sendall((json.dumps(pacote) + '\n').encode('utf-8'))
                            print(f"Mensagem {id_mensagem} encaminhada para {destinatario}.")

                        except Exception as e:
                            print(f"Falha ao encaminhar mensagens: {e}")
                    else:
                        print(f"{destinatario} está offline. Mensagem {id_mensagem} armazenada.")

                elif acao == "obter_chave_publica":
                    destinatario = requisicao.get("destinatario")

                    if not destinatario:
                        print("Destinatário não informado.")
                        continue
                    try:
                        with sqlite3.connect("usuarios.db") as conn:
                            cursor = conn.cursor()

                            cursor.execute("""
                                SELECT chave_publica, chave_publica_assinatura 
                                FROM usuarios 
                                WHERE username = ?
                                """, (destinatario,))
                            resultado = cursor.fetchone()

                        if resultado:
                            resposta = {
                                "acao": "chave_publica_destinatario",
                                "destinatario": destinatario,
                                "chave_publica": resultado[0],
                                "chave_publica_assinatura": resultado[1]
                            }

                            cliente_socket.sendall((json.dumps(resposta) + '\n').encode("utf-8"))
                            print(f"Chaves públicas de {destinatario} enviadas para {usuario}.")

                        else:
                            print(f"Usuário {destinatario} não encontrado.")

                            resposta = {
                                "acao": "chave_publica_destinatario",
                                "destinatario": destinatario,
                                "chave_publica": None,
                                "chave_publica_assinatura": None
                            }

                            cliente_socket.sendall((json.dumps(resposta) + '\n').encode("utf-8"))

                    except Exception as e:
                        print(f"Consulta de chaves publicas: {e}")

                elif acao == "atualizar_chave_publica":
                    chave_publica = requisicao.get("chave_publica")
                    chave_publica_assinatura = requisicao.get("chave_publica_assinatura")

                    if not chave_publica or not chave_publica_assinatura:
                        print(f"Chaves públicas ausentes na solicitação de {usuario}.")

                    else:
                        try:
                            with sqlite3.connect("usuarios.db") as conn:
                                cursor = conn.cursor()

                                cursor.execute("""
                                    UPDATE usuarios
                                    SET chave_publica = ?,
                                        chave_publica_assinatura = ?
                                    WHERE username = ?
                                    """,
                                    (chave_publica, chave_publica_assinatura, usuario)
                                )

                                if cursor.rowcount > 0:
                                    print(f"Chaves públicas atualizadas para {usuario}.")

                                else:
                                    print(f"Usuário {usuario} não encontrado.")

                        except Exception as e:
                            print(f"Falha ao atualizar chaves publicas: {e}.")

                elif acao == "confirmar_entrega":
                    id_mensagem = requisicao.get("id_mensagem")

                    if id_mensagem is not None:
                        conn = sqlite3.connect('usuarios.db')
                        cursor = conn.cursor()

                        cursor.execute('''
                            UPDATE mensagens
                            SET entregue = 1
                            WHERE id = ? AND destinatario = ? AND entregue = 0
                        ''', (id_mensagem, usuario))

                        if cursor.rowcount > 0:
                            print(f"[OK] Mensagem {id_mensagem} confirmada por {usuario}.")
                        else:
                            print(f"[AVISO] Confirmação inválida ou já processada: {id_mensagem}.")

                        conn.commit()
                        conn.close()

                elif acao == "digitando":
                    tratar_digitando(requisicao)

                elif acao == "parou_digitacao":
                    tratar_parar_digitacao(requisicao)

                elif acao == "confirmar_troca_chave":
                    id_troca = requisicao.get("id_troca")
                    if id_troca is not None:
                        conn = sqlite3.connect('usuarios.db')
                        cursor = conn.cursor()
                        cursor.execute('''
                            DELETE FROM trocas_chaves
                            WHERE id = ? AND destinatario = ?
                        ''',(id_troca, usuario))

                        if cursor.rowcount > 0:
                            print(f"[OK] Solicitação de chave {id_troca} removida do banco.")
                        else:
                            print(f"[AVISO] Solicitação {id_troca} não encontrada.")
                        conn.commit()
                        conn.close()

    except Exception as e:
        print(f"Conexão perdida com {usuario}: {e}")

    finally:

        with lock:
            if usuario in usuarios_online:
                del usuarios_online[usuario]

        cliente_socket.close()

        print(f"Conexão encerrada: {usuario}")

def salvar_mensagem_offline(remetente, destinatario, dados_cifrados, timestamp):
    conn = sqlite3.connect('usuarios.db')
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO mensagens (remetente, destinatario, mensagem, timestamp, entregue)
        VALUES (?, ?, ?, ?, 0)
    ''', (remetente, destinatario, dados_cifrados, timestamp))
    conn.commit()
    id_mensagem = cursor.lastrowid
    conn.close()
    return id_mensagem

def autenticar_usuario(usuario, senha):
    conn = sqlite3.connect('usuarios.db')
    cursor = conn.cursor()

    try:
        cursor.execute(
            'SELECT senha_hash FROM usuarios WHERE username = ?',
            (usuario,)
        )
        resultado = cursor.fetchone()

        if resultado is None:
            return False

        senha_armazenada = resultado[0]

        if senha_armazenada.startswith("$argon2"):
            try:
                senha_valida = ph.verify(senha_armazenada, senha)
            except (VerificationError, InvalidHash):
                return False

            if senha_valida and ph.check_needs_rehash(senha_armazenada):
                novo_hash = ph.hash(senha)

                cursor.execute(
                    'UPDATE usuarios SET senha_hash = ? WHERE username = ?',
                    (novo_hash, usuario)
                )
                conn.commit()
            return senha_valida

        hash_antigo = hashlib.sha256(senha.encode()).hexdigest()

        if hmac.compare_digest(senha_armazenada, hash_antigo):
            novo_hash = ph.hash(senha)

            cursor.execute(
                'UPDATE usuarios SET senha_hash = ? WHERE username = ?',
                (novo_hash, usuario)
            )
            conn.commit()

            return True
        return False
    finally:
        conn.close()


def iniciar_servidor():
    inicializar_banco()

    contexto_tls = criar_contexto_servidor()
    server_socket = socket(AF_INET, SOCK_STREAM)
    server_socket.setsockopt(SOL_SOCKET, SO_REUSEADDR, 1)
    server_socket.bind(("127.0.0.1", 12345))
    server_socket.listen()

    print("Servidor ouvindo na porta 12345 com TLS 1.3...")

    while True:
        cliente_socket, endereco = server_socket.accept()

        try:
            cliente_seguro = proteger_socket_servidor(
                cliente_socket,
                contexto_tls
            )

            thread = threading.Thread(
                target=lidar_com_usuario,
                args=(cliente_seguro, endereco),
                daemon=True
            )
            thread.start()
        except Exception as e:
            print(f"Erro ao proteger conexão de {endereco}: {e}")
            cliente_socket.close()

def tratar_digitando(requisicao):
    destinatario = requisicao.get("destinatario")
    remetente = requisicao.get("remetente")
    with lock:
        if destinatario in usuarios_online:
            socket_dest = usuarios_online[destinatario]
            status = {
                "acao": "status_digitacao",
                "usuario": remetente,
                "digitando": True
            }
            socket_dest.send((json.dumps(status) + '\n').encode('utf-8'))
            print(f"{remetente} está digitando para {destinatario}")

def tratar_parar_digitacao(requisicao):
    destinatario = requisicao.get("destinatario")
    remetente = requisicao.get("remetente")
    with lock:
        if destinatario in usuarios_online:
            socket_dest = usuarios_online[destinatario]
            status = {
                "acao": "status_digitacao",
                "usuario": remetente,
                "digitando": False
            }
            socket_dest.send((json.dumps(status) + '\n').encode('utf-8'))
            print(f"{remetente} parou de digitar para {destinatario}")
    

if __name__ == "__main__":
    iniciar_servidor()

