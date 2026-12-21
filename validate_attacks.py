# validate_attacks.py
import socket
import time
import requests
from config import PORTS
from database import get_conn

def simulate_ssh_brute():
    for user, pwd in [("root", "123456"), ("admin", "admin"), ("test", "test")]:
        s = socket.create_connection(("127.0.0.1", PORTS["ssh"]), timeout=3)
        s.recv(256)
        s.sendall(b"SSH-2.0-Client\r\n")
        s.sendall(f"USER {user}\r\n".encode())
        s.sendall(f"PASS {pwd}\r\n".encode())
        s.close()
        time.sleep(0.2)
    print("[SIM] SSH brute force done")

def simulate_web_traversal():
    for path in ["/../../etc/passwd", "/admin?id=1' UNION SELECT 1--"]:
        try:
            requests.get(f"http://127.0.0.1:{PORTS['web']}{path}", timeout=3)
        except Exception:
            pass
    print("[SIM] Web path traversal done")

def simulate_ftp_anon():
    s = socket.create_connection(("127.0.0.1", PORTS["ftp"]), timeout=3)
    s.recv(256)
    s.sendall(b"USER anonymous\r\n")
    s.recv(256)
    s.sendall(b"PASS anonymous@\r\n")
    s.recv(256)
    s.close()
    print("[SIM] FTP anonymous login done")

def simulate_smb_probe():
    s = socket.create_connection(("127.0.0.1", PORTS["smb"]), timeout=3)
    s.sendall(b"\x00\x00\x00\x85\xffSMB\x72\x00\x00\x00\x00")
    time.sleep(0.5)
    s.close()
    print("[SIM] SMB probe done")

def verify():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM events")
    total = cur.fetchone()[0]
    cur.execute("SELECT technique_id, COUNT(*) FROM mitre_mapping GROUP BY technique_id")
    rows = cur.fetchall()
    print("\n=== VALIDATION REPORT ===")
    print(f"Total events captured: {total}")
    print("MITRE technique distribution:")
    for tid, cnt in rows:
        print(f"  {tid}: {cnt}")
    cur.execute("SELECT COUNT(*) FROM attackers")
    print(f"Unique attacker IPs: {cur.fetchone()[0]}")
    print("=========================\n")

if __name__ == "__main__":
    print("Starting simulated attacks against localhost honeypots...\n")
    simulate_ssh_brute()
    simulate_web_traversal()
    simulate_ftp_anon()
    simulate_smb_probe()
    time.sleep(1)
    verify()