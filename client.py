import socket
import ssl
import json

SERVER = "127.0.0.1"
PORT = 9000


def pretty_print(host, port, result):
    print(f"\n[{host}:{port}]")
    print(f"  Server   : {result.get('server', 'Unknown')}")
    print(f"  Version  : {result.get('version', 'Unknown')}")


def scan(host, port):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    s = ctx.wrap_socket(socket.socket(), server_hostname=SERVER)
    s.connect((SERVER, PORT))

    s.send(f"{host}:{port}".encode())
    data = s.recv(4096).decode()
    s.close()

    try:
        result = json.loads(data)
        pretty_print(host, port, result)
    except:
        print(f"\n[{host}:{port}]")
        print("  Error    : Invalid response from server")


# Scans
scan("example.com", 80)
scan("example.com", 443)
scan("scanme.nmap.org", 80)
scan("scanme.nmap.org", 443)
scan("httpbin.org", 80)
scan("neverssl.com", 80)