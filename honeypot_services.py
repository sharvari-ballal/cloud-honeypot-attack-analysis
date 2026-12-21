# honeypot_services.py
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from database import insert_event
from mitre_mapper import map_event

def _record(service, addr, event_type, payload=""):
    eid = insert_event(service, addr[0], addr[1], event_type, payload)
    map_event(eid, service, payload)
    print(f"[{service.upper()}] {addr[0]}:{addr[1]} -> {event_type} | {payload[:80]}")

def ssh_service(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(50)
    print(f"[SSH] Listening on :{port}")
    while True:
        cli, addr = srv.accept()
        _record("ssh", addr, "connect", "SSH connection")
        try:
            cli.sendall(b"SSH-2.0-OpenSSH_8.1\r\n")
            data = cli.recv(1024).decode(errors="ignore")
            if data:
                _record("ssh", addr, "login_attempt", data.strip())
                cli.sendall(b"Permission denied, please try again.\r\n")
        except Exception:
            pass
        finally:
            cli.close()

def telnet_service(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(50)
    print(f"[TELNET] Listening on :{port}")
    while True:
        cli, addr = srv.accept()
        _record("telnet", addr, "connect", "Telnet connection")
        try:
            cli.sendall(b"login: ")
            user = cli.recv(256).decode(errors="ignore").strip()
            cli.sendall(b"Password: ")
            pwd = cli.recv(256).decode(errors="ignore").strip()
            _record("telnet", addr, "login_attempt", f"user={user} pass={pwd}")
            cli.sendall(b"Login incorrect\r\n")
        except Exception:
            pass
        finally:
            cli.close()

def ftp_service(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(50)
    print(f"[FTP] Listening on :{port}")
    while True:
        cli, addr = srv.accept()
        _record("ftp", addr, "connect", "FTP connection")
        try:
            cli.sendall(b"220 FTP server ready\r\n")
            while True:
                data = cli.recv(1024).decode(errors="ignore").strip()
                if not data:
                    break
                _record("ftp", addr, "command", data)
                if data.upper().startswith("USER"):
                    cli.sendall(b"331 Password required\r\n")
                elif data.upper().startswith("PASS"):
                    cli.sendall(b"530 Login incorrect\r\n")
                else:
                    cli.sendall(b"530 Not logged in\r\n")
        except Exception:
            pass
        finally:
            cli.close()

def smb_service(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(50)
    print(f"[SMB] Listening on :{port}")
    while True:
        cli, addr = srv.accept()
        _record("smb", addr, "connect", "__SMB_CONNECT__")
        try:
            data = cli.recv(256)
            if data:
                _record("smb", addr, "probe", data.hex()[:100])
        except Exception:
            pass
        finally:
            cli.close()

class WebHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def _handle(self):
        payload = f"{self.command} {self.path}"
        eid = insert_event("web", self.client_address[0], self.client_address[1],
                           "request", payload)
        map_event(eid, "web", payload)
        print(f"[WEB] {self.client_address[0]} -> {payload[:100]}")
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Not Found")
    do_GET = do_POST = do_PUT = do_DELETE = _handle

def web_service(port):
    srv = ThreadingHTTPServer(("0.0.0.0", port), WebHandler)
    print(f"[WEB] Listening on :{port}")
    srv.serve_forever()