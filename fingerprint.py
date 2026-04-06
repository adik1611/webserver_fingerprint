
import socket
import ssl
import re

TIMEOUT = 3

def safe_recv(sock):
    sock.settimeout(TIMEOUT)
    try:
        return sock.recv(4096).decode(errors="ignore")
    except:
        return ""

def tcp_banner(host, port):
    try:
        s = socket.socket()
        s.settimeout(TIMEOUT)
        s.connect((host, port))
        data = safe_recv(s)
        s.close()
        return data
    except:
        return ""

def http_probe(host, port):
    try:
        s = socket.socket()
        s.settimeout(TIMEOUT)
        s.connect((host, port))

        request = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        s.send(request.encode())

        data = safe_recv(s)
        s.close()
        return data
    except:
        return ""

def https_probe(host, port):
    try:
        context = ssl.create_default_context()
        s = context.wrap_socket(socket.socket(), server_hostname=host)
        s.settimeout(TIMEOUT)
        s.connect((host, port))

        request = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        s.send(request.encode())

        data = safe_recv(s)
        s.close()
        return data
    except:
        return ""

def identify(resp):
    signatures = ["Apache", "nginx", "IIS", "LiteSpeed"]
    for sig in signatures:
        if sig.lower() in resp.lower():
            return sig
    return "Unknown"

def extract_version(resp):
    match = re.search(r"Server:\s*(.*)", resp)
    return match.group(1) if match else "Unknown"

def fingerprint(host, port):
    banner = tcp_banner(host, port)

    if port == 80:
        http = http_probe(host, port)
        https = ""
    elif port == 443:
        http = ""
        https = https_probe(host, port)
    else:
        http = ""
        https = ""

    combined = banner + http + https

    return {
        "server": identify(combined),
        "version": extract_version(combined),
        "sample": combined[:200]
    }
