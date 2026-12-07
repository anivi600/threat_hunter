"""
Simple viewer for forensics.db  (run threat_hunter_demo.py first)
Run:  python view_db.py
Prints the tables in readable form and saves them to database_view.txt
"""
import os
import sqlite3
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "forensics.db")
OUT_FILE = os.path.join(BASE_DIR, "database_view.txt")
PACKET_ROWS_TO_SHOW = 25      # change this to show more or fewer packets


def make_table(headers, rows):
    """Turn rows into a neat text table."""
    widths = [len(h) for h in headers]
    for r in rows:
        for i, v in enumerate(r):
            widths[i] = max(widths[i], len(str(v)))
    line = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    out = [line]
    out.append("| " + " | ".join(h.ljust(w) for h, w in zip(headers, widths)) + " |")
    out.append(line)
    for r in rows:
        out.append("| " + " | ".join(str(v).ljust(w) for v, w in zip(r, widths)) + " |")
    out.append(line)
    return "\n".join(out)


def main():
    if not os.path.exists(DB_FILE):
        sys.exit("forensics.db not found - run threat_hunter_demo.py first")
    db = sqlite3.connect(DB_FILE)
    text = []

    total = db.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    text.append(f"DATABASE: {os.path.basename(DB_FILE)}")
    text.append(f"Tables: packets ({total} rows), findings "
                f"({db.execute('SELECT COUNT(*) FROM findings').fetchone()[0]} rows)\n")

    # ---- findings table (signature shortened so it fits the screen) ----
    text.append("TABLE: findings  (attacks detected)")
    rows = db.execute("SELECT id, attack, attacker, target, detail, severity, "
                      "substr(signature,1,16) || '...' FROM findings").fetchall()
    text.append(make_table(
        ["id", "attack", "attacker", "target", "detail", "severity", "signature"], rows))

    # ---- packets table ----
    text.append(f"\nTABLE: packets  (first {PACKET_ROWS_TO_SHOW} of {total})")
    rows = db.execute("SELECT id, ts, src, dst, sport, dport, proto, flags, size, "
                      "substr(signature,1,12) || '...' FROM packets LIMIT ?",
                      (PACKET_ROWS_TO_SHOW,)).fetchall()
    text.append(make_table(
        ["id", "ts", "src", "dst", "sport", "dport", "proto", "flags", "size", "signature"],
        rows))

    # ---- packets per sender summary ----
    text.append("\nSUMMARY: packets per source IP")
    rows = db.execute("SELECT src, COUNT(*) FROM packets GROUP BY src "
                      "ORDER BY COUNT(*) DESC").fetchall()
    text.append(make_table(["src", "packet_count"], rows))

    result = "\n".join(text)
    print(result)
    with open(OUT_FILE, "w", encoding="utf-8") as f:
        f.write(result)
    print(f"\nSaved to {os.path.basename(OUT_FILE)}")
    db.close()


if __name__ == "__main__":
    main()