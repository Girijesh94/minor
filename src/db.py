import sqlite3

class AlertDB:
    def __init__(self, path="alerts.db"):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self._init_table()

    def _init_table(self):
        cur = self.conn.cursor()
        cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL,
            type TEXT,
            src TEXT,
            dst TEXT,
            meta TEXT
        )""")
        self.conn.commit()

    def insert_alert(self, ts, typ, src, dst, meta):
        cur = self.conn.cursor()
        cur.execute("INSERT INTO alerts (ts,type,src,dst,meta) VALUES (?,?,?,?,?)",
                    (ts, typ, src, dst, meta))
        self.conn.commit()

    def get_recent(self, limit=100):
        cur = self.conn.cursor()
        cur.execute("SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,))
        return cur.fetchall()
