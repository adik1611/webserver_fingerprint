
import socket
import ssl
import threading
import json
from fingerprint import fingerprint

HOST = "0.0.0.0"
PORT = 9000

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("ssl_cert/server.crt", "ssl_cert/server.key")

def handle(conn):
    try:
        data = conn.recv(1024).decode()
        host, port = data.split(":")
        result = fingerprint(host, int(port))
        conn.send(json.dumps(result).encode())
    except Exception as e:
        conn.send(str(e).encode())
    finally:
        conn.close()

def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(10)

    print("Server running on port 9000")

    while True:
        client, _ = s.accept()
        secure = context.wrap_socket(client, server_side=True)
        threading.Thread(target=handle, args=(secure,), daemon=True).start()

main()
