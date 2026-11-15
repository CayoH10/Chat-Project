import tkinter as tk
from tkinter import simpledialog, messagebox, scrolledtext
from datetime import datetime, time
from Security import proteger_socket_cliente
import socket
import json
import threading
import time
import os
import base64
import traceback

from Security import (
    gerar_chaves_dh,
    serializar_chave_publica,
    carregar_chave_publica,
    derivar_chave_sessao,
    criptografar_mensagem,
    descriptografar_mensagem
)

timer_digitacao = None
sock = None
usuario = ""
destinatario_atual = ""
buffer = ""
contatos_disponiveis = []
conversas = {}
estado_troca_chaves = {}
chaves_sessao = {}

def registrar_gui():
    username = entry_novo_usuario.get()
    senha = entry_nova_senha.get()

    if not username or not senha:
        messagebox.showwarning("Campos vazios", "Preencha todos os campos.")
        return
    cliente_socket = None

    try:
        cliente_socket = conectar_servidor()

        mensagem = {
            "acao": "registrar",
            "username": username,
            "senha": senha
        }

        cliente_socket.sendall((json.dumps(mensagem) + '\n').encode('utf-8'))
        dados = b""

        while b'\n' not in dados:
            parte = cliente_socket.recv(4096)

            if not parte:
                raise ConnectionError("O servidor encerrou a conexão")
            dados += parte

        linha,_ = dados.split(b'\n', 1)
        resposta_json = json.loads(linha.decode('utf-8'))

        if resposta_json.get("status") == "ok":
            messagebox.showinfo("Sucesso", "Registro realizado com sucesso.")
            frame_registro.pack_forget()
            frame_login.pack()
        else:
            messagebox.showerror("Erro", f"Erro ao registrar: {resposta_json.get('mensagem')}")

    except Exception as e:
        messagebox.showerror("Erro", f"Falha na conexão com servidor.\n{e}")

    finally:
        if cliente_socket:
            cliente_socket.close()

def conectar_servidor():
    cliente_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cliente_socket.connect(('127.0.0.1', 12345))
    try:
        cliente_seguro = proteger_socket_cliente(cliente_socket)
        return cliente_seguro
    except Exception:
        cliente_socket.close()
        raise

def enviar_json(dado):
    global sock

    if sock is None:
        raise ConnectionError("Não há conexão com o servidor.")
    
    mensagem = json.dumps(dado) + '\n'
    sock.sendall(mensagem.encode('utf-8'))

def tentar_reconectar():
    global sock, buffer

    try:
        print("[INFO] Tentando reconectar...")

        novo_socket = conectar_servidor()

        login_msg = {
            "acao": "login",
            "username": usuario,
            "senha": entry_senha.get()
        }

        novo_socket.sendall((json.dumps(login_msg) + '\n').encode('utf-8'))

        dados = b""

        while b'\n' not in dados:
            parte = novo_socket.recv(4096)

            if not parte:
                raise ConnectionError("Servidor encerrou a conexão.")
            dados += parte
        linha, restante = dados.split(b'\n', 1)
        resposta = json.loads(linha.decode('utf-8'))

        if resposta.get("status") == "ok":
            sock = novo_socket
            buffer = restante.decode('utf-8')
            print("[INFO] Reconectado com sucesso.")
        else:
            novo_socket.close()
            print("[ERRO] Falha ao reconectar:", resposta.get("mensagem"))

    except Exception as e:
        print(f"[ERRO] Não foi possivel reconectar: {e}")

def receber_mensagens():
    global sock, buffer

    while True:
        try:
            dados = sock.recv(4096)

            if not dados:
                raise ConnectionError("Servidor encerrou a conexão.")

            buffer += dados.decode('utf-8')

            while '\n' in buffer:
                linha, buffer = buffer.split('\n', 1)

                if not linha.strip():
                    continue

                try:
                    mensagem = json.loads(linha)
                    acao = mensagem.get("acao")

                    if acao == "enviar_mensagem":
                        remetente = mensagem["remetente"]
                        nonce = base64.b64decode(mensagem["nonce"])
                        mensagem_cifrada = base64.b64decode(mensagem["mensagem_cifrada"])
                        timestamp = mensagem["timestamp"]

                        chave = chaves_sessao.get(remetente)

                        if chave is None:
                            print(f"[ERRO] Chave de sessão não encontrada para {remetente}.")
                            continue

                        try:
                            texto = descriptografar_mensagem(
                                chave,
                                nonce,
                                mensagem_cifrada
                            )

                            if remetente not in conversas:
                                 conversas[remetente] = []

                            conversas[remetente].append((remetente, texto, timestamp))

                            id_mensagem = mensagem.get("id_mensagem")

                            if id_mensagem is not None:
                                enviar_json({
                                    "acao": "confirmar_entrega",
                                    "id_mensagem": id_mensagem
                                })

                            if remetente == destinatario_atual:
                                root.after(0, mostrar_conversa, destinatario_atual)

                        except Exception as e:
                            print(f"[ERRO] Falha ao descriptografar mensagem: {e}")

                    elif acao == "trocar_chave":
                        responder_troca_chaves(mensagem)

                    elif acao == "resposta_chave":
                        receber_resposta_chaves(mensagem)

                    elif acao == "status_digitacao":
                        status = (
                            f"{mensagem['usuario']} esta digitando..."
                            if mensagem['digitando']
                            else ""
                        )

                        root.after(0, lambda s=status: label_status.config(text=s))

                    else:
                        print(f"[WARN] Ação desconhecida: {acao}")
                except json.JSONDecodeError as e:
                    print(f"[ERRO] JSON inválido: {e}")
        except Exception as e:
            print(f"[ERRO] Conexão perdida: {e}")
            traceback.print_exc()
            atualizar_status_conexao("Conexão perdida. Tentando reconectar...", "red")
            root.after(0, lambda: messagebox.showwarning("Conexão perdida", "Tentando reconectar ao servidor..."))
            tentar_reconectar()
            break
        
def mostrar_mensagem(texto):
    chat_area.config(state='normal')
    chat_area.insert(tk.END, texto + "\n")
    chat_area.config(state='disabled')
    chat_area.see(tk.END)

def ao_digitar(event):
    global timer_digitacao

    if not destinatario_atual or sock is None:
        return
    
    enviar_json({
        "acao": "digitando",
        "remetente": usuario,
        "destinatario": destinatario_atual
    })

    if timer_digitacao:
        timer_digitacao.cancel()

    timer_digitacao = threading.Timer(2.0, notificar_parou_digitar, args=(sock, usuario, destinatario_atual))
    timer_digitacao.start()
  

def listar_contatos():
    cliente_socket = None

    try:
        cliente_socket = conectar_servidor()

        mensagem = {"acao": "listar_contatos"}
        cliente_socket.sendall((json.dumps(mensagem) + '\n').encode('utf-8'))

        dados = b""
        while b'\n' not in dados:
            parte = cliente_socket.recv(4096)
            
            if not parte:
                raise ConnectionError("O servidor encerrou a conexão.")
            dados += parte

        linha, _ = dados.split(b'\n', 1)
        return json.loads(linha.decode('utf-8'))

    except Exception as e:
        print(f"[ERRO] Falha ao listar contatos: {e}")

        return {
            "status": "erro",
            "mensagem": "Erro ao listar contatos."
        }
    finally:
        if cliente_socket:
            cliente_socket.close()
    
    
def carregar_contatos():
    global contatos_disponiveis
    resposta = listar_contatos()
    if resposta.get("status") == "ok":
        contatos_disponiveis = [
            contato for contato in resposta.get("usuarios")
            if contato["nome"] != usuario
        ]
        lista_contatos.delete(0, tk.END)
        for contato in contatos_disponiveis:
            nome = contato["nome"]
            status = contato["status"]
            icone = "Online" if status == "online" else "Offline"

            lista_contatos.insert(
                tk.END,
                f"{nome} - {icone}"
            )

    else:
        messagebox.showerror(
            "Erro",
            resposta.get("mensagem")
        )

def enviar_mensagens():
    global timer_digitacao
    chave = chaves_sessao.get(destinatario_atual)

    texto = entry_mensagem.get()
    if not texto.strip():
        return

    if not destinatario_atual:
        messagebox.showwarning(
            "Aviso",
            "Selecione um contato primeiro"
        )
        return

    if chave is None:
        messagebox.showwarning(
            "Criptografia",
            "A chave de sessão ainda não foi estabelecida com este contato."
        )
        return

    nonce, mensagem_cifrada = criptografar_mensagem(chave, texto)
    
    pacote = {
        "acao": "enviar_mensagem",
        "remetente": usuario,
        "destinatario": destinatario_atual,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "mensagem_cifrada": base64.b64encode(mensagem_cifrada).decode("utf-8")
    }
    enviar_json(pacote)

    if destinatario_atual not in conversas:
        conversas[destinatario_atual] = []
    conversas[destinatario_atual].append(("Você", texto, pacote["timestamp"]))

    mostrar_conversa(destinatario_atual)
    entry_mensagem.delete(0, tk.END)

    if timer_digitacao:
        timer_digitacao.cancel()
        timer_digitacao = None

    notificar_parou_digitar(sock, usuario, destinatario_atual)

root = tk.Tk()
root.title("Chat App")
root.geometry("300x250")

# Tela Inicial
frame_inicio = tk.Frame(root)
frame_inicio.pack()

def mostrar_login():
    frame_inicio.pack_forget()
    frame_login.pack()

def mostrar_registro():
    frame_inicio.pack_forget()
    frame_registro.pack()

btn_login = tk.Button(frame_inicio, text="Entrar", width=20, command=mostrar_login)
btn_login.pack(pady=10)

btn_registrar = tk.Button(frame_inicio, text="Registrar conta", width=20, command=mostrar_registro)
btn_registrar.pack(pady=10)

def atualizar_status_conexao(msg, cor="gray"):
    label_status.config(text=msg, fg=cor)
    if cor == "green":
        label_status.after(5000, lambda: label_status.config(text=""))

def iniciar_chat():
    global usuario, destinatario_atual, sock, buffer

    usuario = entry_usuario.get()
    senha = entry_senha.get()

    if not usuario or not senha:
        messagebox.showwarning("Campos vazios", "Preencha usuário e senha.")
        return
    
    try:
        sock = conectar_servidor()
        login_msg = {
            "acao": "login",
            "username": usuario,
            "senha": senha
        }
        sock.sendall((json.dumps(login_msg) + '\n').encode('utf-8'))

        dados = b""

        while b'\n' not in dados:
            parte = sock.recv(4096)

            if not parte:
                raise ConnectionError("O servidor encerrou a conexão.")

            dados += parte

        linha, restante = dados.split(b'\n', 1)
        resposta = json.loads(linha.decode('utf-8'))

        if resposta.get("status") == "ok":
            buffer = restante.decode('utf-8')

            messagebox.showinfo("Sucesso", "Login realizado com sucesso.")

            frame_login.pack_forget()
            frame_chat.pack()

            threading.Thread(target=receber_mensagens, daemon=True).start()
            carregar_contatos()

            root.after(5000, atualizar_contatos_periodicamente)

        else:
            messagebox.showerror("Erro", resposta.get("Mensagem", "Falha no login"))
            sock.close()
            sock = None
    except Exception as e:
        if sock:
            sock.close()
            sock = None
        messagebox.showerror("Erro", f"Erro ao conectar ao servidor: {e}")


def fazer_login(sock, username, senha):
    login_msg = {
        "acao": "login",
        "username": username,
        "senha": senha
    }
    sock.send(json.dumps(login_msg).encode('utf-8'))
    resposta = json.loads(sock.recv(1024).decode('utf-8'))
    return resposta

def receber_mensagens_pendentes(sock):
    mensagens = []
    sock.settimeout(1.0)
    try:
        while True:
            dados = sock.recv(4096).decode('utf-8')
            if not dados:
                break
            mensagem = json.loads(dados)
            mensagens.append(mensagem)
    except socket.timeout:
        pass
    finally:
        sock.settimeout(None)

    return mensagens

def escutar_servidor(sock, atualizar_interface):
    try:
        while True:
            dados = sock.recv(4096).decode('utf-8')
            if not dados:
                break

            mensagem = json.loads(dados)
            acao = mensagem.get("acao")

            if mensagem.get("acao") == "enviar_mensagem":
                remetente = mensagem.get("remetente")
                texto = mensagem.get("mensagem")
                print(f"\nMensagem de {remetente}: {texto}\n> ", end="")
            elif acao == "status_digitacao":
                usuario = mensagem.get("usuario")
                if mensagem.get("digitando"):
                    print(f"\n {usuario} está digitando...\n> ", end="")
                else:
                    print(f"\n {usuario} parou de digitar.\n> ", end="")
               
    except:
       atualizar_interface("Conexão com servidor perdida.")
    finally:
        sock.close()
    

def selecionar_contato(event):
    global destinatario_atual
    indice = lista_contatos.curselection()
    if indice:
        contato = contatos_disponiveis[indice[0]]
        destinatario_atual = contato["nome"]
        label_status.config(text=f"Conversando com: {destinatario_atual}")
        print(f"[DEBUG] {usuario} selecionou {destinatario_atual}")
        print("[DEBUG] Chaves de sessão:", list(chaves_sessao.keys()))
        print("[DEBUG] Trocas em andamento:", list(estado_troca_chaves.keys()))

        if (
            destinatario_atual not in chaves_sessao
            and destinatario_atual not in estado_troca_chaves
        ):
            print("[DEBUG] Condição satisfeita. Iniciando troca.")
            iniciar_troca_chaves()
        else:
            print("[DEBUG] Condição não satisfeita. Troca não iniciada.")
        mostrar_conversa(destinatario_atual)

lista_contatos = tk.Listbox(root, height=10)
lista_contatos.pack(padx=10, pady=10)
lista_contatos.bind("<<ListboxSelect>>", selecionar_contato)

def mostrar_conversa(contato):
    chat_area.config(state=tk.NORMAL)
    chat_area.delete("1.0", tk.END)
    mensagens = conversas.get(contato, [])

    for remetente, mensagem, timestamp in mensagens:
        chat_area.insert(tk.END, f"{remetente}: {mensagem}\n")
    chat_area.config(state=tk.DISABLED)

def notificar_digitacao(sock, remetente, destinatario):
    if sock is None:
        return

    mensagem = {
        "acao": "digitando",
        "remetente": remetente,
        "destinatario": destinatario
    }

    sock.sendall((json.dumps(mensagem) + '\n').encode('utf-8'))

def notificar_parou_digitar(sock, remetente, destinatario):
    if sock is None:
        return

    mensagem = {
        "acao": "parou_digitacao",
        "remetente": remetente,
        "destinatario": destinatario
    }

    sock.sendall((json.dumps(mensagem) + '\n').encode('utf-8'))

def atualizar_contatos_periodicamente():
    carregar_contatos()
    root.after(5000, atualizar_contatos_periodicamente)

def iniciar_troca_chaves():
    print(f"[DEBUG] iniciar_troca_chaves() chamada para {destinatario_atual}")
    if not destinatario_atual:
        return

    chave_privada, chave_publica = gerar_chaves_dh()

    chave_publica_bytes = serializar_chave_publica(chave_publica)
    salt = os.urandom(16)

    estado_troca_chaves[destinatario_atual] = {
        "chave_privada": chave_privada,
        "salt": salt
    }

    pacote = {
        "acao": "trocar_chave",
        "remetente": usuario,
        "destinatario": destinatario_atual,
        "chave_publica": base64.b64encode(
            chave_publica_bytes
        ).decode("utf-8"),
        "salt": base64.b64encode(salt).decode("utf-8")
    }
    print(f"[DEBUG] Enviando solicitação de chave para {destinatario_atual}")
    enviar_json(pacote)

def responder_troca_chaves(requisicao):
    remetente = requisicao.get("remetente")
    chave_publica_remota = requisicao.get("chave_publica") 
    salt_recebido = requisicao.get("salt")

    if not remetente or not chave_publica_remota or not salt_recebido:
        print("[ERRO] Solicitação de troca de chaves incompleta")
        return

    chave_privada, chave_publica = gerar_chaves_dh()

    chave_bytes = base64.b64decode(chave_publica_remota)
    chave_publica_remota = carregar_chave_publica(chave_bytes)
    salt = base64.b64decode(salt_recebido)

    chave_sessao = derivar_chave_sessao(
        chave_privada,
        chave_publica_remota,
        salt
    )

    chaves_sessao[remetente] = chave_sessao

    pacote = {
        "acao": "resposta_chave",
        "remetente": usuario,
        "destinatario": remetente,
        "chave_publica": base64.b64encode(serializar_chave_publica(chave_publica)).decode('utf-8'),
        "salt": salt_recebido
    }
    enviar_json(pacote)
    id_troca = requisicao.get("id_troca")
    if id_troca is not None:
        enviar_json({"acao": "confirmar_troca_chave", "id_troca": id_troca})
        print(f"[OK] Solicitação de chave {id_troca} confirmada.")

def receber_resposta_chaves(requisicao):
    remetente = requisicao.get("remetente")
    chave_publica_remota = requisicao.get("chave_publica")
    salt_recebido = requisicao.get("salt")

    if not remetente or not chave_publica_remota or not salt_recebido:
        print("[ERRO] Resposta de troca de chaves incompleta.")
        return

    estado = estado_troca_chaves.get(remetente)

    if estado is None:
        print(f"[AVISO] Resposta de chave inesperada de {remetente}.")
        return
    chave_privada = estado["chave_privada"]
    salt_original = estado["salt"]
    salt = base64.b64decode(salt_recebido)

    if salt != salt_original:
        print("[ERRO] O salt recebido não corresponde ao original.")
        return

    chave_bytes = base64.b64decode(chave_publica_remota)
    chave_publica = carregar_chave_publica(chave_bytes)

    chave_sessao = derivar_chave_sessao(
        chave_privada,
        chave_publica,
        salt_original
    )

    chaves_sessao[remetente] = chave_sessao

    del estado_troca_chaves[remetente]
    print(f"[OK] chave de sessao estabelecida com {remetente}.")


# Tela de Login
frame_login = tk.Frame(root)

tk.Label(frame_login, text="Usuário:").pack()
entry_usuario = tk.Entry(frame_login)
entry_usuario.pack()

tk.Label(frame_login, text="Senha:").pack()
entry_senha = tk.Entry(frame_login, show="*")
entry_senha.pack()

btn_entrar_chat = tk.Button(frame_login, text="Entrar no chat", command=iniciar_chat)  
btn_entrar_chat.pack(pady=10)


frame_registro = tk.Frame(root)

tk.Label(frame_registro, text="Novo usuário:").pack()
entry_novo_usuario = tk.Entry(frame_registro)
entry_novo_usuario.pack()

tk.Label(frame_registro, text="Nova senha:").pack()
entry_nova_senha = tk.Entry(frame_registro, show="*")
entry_nova_senha.pack()

btn_finalizar_registro = tk.Button(frame_registro, text="Registrar", command=registrar_gui) 
btn_finalizar_registro.pack(pady=10)

# Inicia com tela de boas-vindas
frame_inicio.pack()

frame_chat = tk.Frame(root)

chat_area = scrolledtext.ScrolledText(frame_chat, height=15, width=50, state='disabled')
chat_area.pack(padx=10, pady=10)

label_status = tk.Label(frame_chat, text="", fg="gray")
label_status.pack()

frame_input = tk.Frame(frame_chat)
frame_input.pack(pady=10)

entry_mensagem = tk.Entry(frame_input, width=40)
entry_mensagem.pack(side=tk.LEFT)
entry_mensagem.bind("<KeyPress>", ao_digitar)

btn_enviar = tk.Button(frame_input, text="Enviar", command=enviar_mensagens)
btn_enviar.pack(side=tk.LEFT, padx=5)

root.mainloop()
