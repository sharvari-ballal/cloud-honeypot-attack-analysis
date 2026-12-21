# config.py
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "honeypot.db")

PORTS = {
    "ssh": 2222,
    "telnet": 2323,
    "ftp": 2121,
    "smb": 4450,
    "web": 8080,
}

MITRE_RULES = [
    (r"(.../|etc/passwd|cmd\.exe|union\s+select)", "T1190",
     "Exploit Public-Facing Application", "Initial Access"),
    (r"__SMB_CONNECT__", "T1021.002", "Remote Services: SMB/Windows Admin Shares",
     "Lateral Movement"),
    (r"(wget|curl|/dev/tcp|powershell|bash\s+-c)", "T1059",
     "Command and Scripting Interpreter", "Execution"),
    (r"(login_attempt|USER |PASS |SSH-|anon)", "T1110",
     "Brute Force", "Credential Access"),
]