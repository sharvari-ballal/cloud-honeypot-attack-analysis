# run_all.py
import threading
from config import PORTS
from database import init_db
from honeypot_services import (
    ssh_service, telnet_service, ftp_service, smb_service, web_service
)

if __name__ == "__main__":
    init_db()
    services = [
        (ssh_service, PORTS["ssh"]),
        (telnet_service, PORTS["telnet"]),
        (ftp_service, PORTS["ftp"]),
        (smb_service, PORTS["smb"]),
        (web_service, PORTS["web"]),
    ]
    for func, port in services:
        t = threading.Thread(target=func, args=(port,), daemon=True)
        t.start()
    print("\n=== All honeypot services running. Ctrl+C to stop. ===\n")
    try:
        while True:
            threading.Event().wait(1)
    except KeyboardInterrupt:
        print("\nShutting down.")