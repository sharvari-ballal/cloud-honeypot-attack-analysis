# mitre_mapper.py
import re
from config import MITRE_RULES
from database import get_conn

def map_event(event_id, service, payload):
    matched = []
    text = f"{service} {payload}"
    for pattern, tid, tname, tactic in MITRE_RULES:
        if re.search(pattern, text, re.IGNORECASE):
            matched.append((tid, tname, tactic))
            break

    if not matched:
        matched.append(("UNMAPPED", "Unmapped", "Unknown"))

    conn = get_conn()
    cur = conn.cursor()
    for tid, tname, tactic in matched:
        cur.execute(
            "INSERT INTO mitre_mapping (event_id, technique_id, technique_name, tactic) "
            "VALUES (?, ?, ?, ?)",
            (event_id, tid, tname, tactic)
        )
    conn.commit()
    return matched