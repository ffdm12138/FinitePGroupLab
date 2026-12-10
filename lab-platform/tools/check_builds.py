import sqlite3
conn = sqlite3.connect('.coord/state.sqlite')
c = conn.cursor()
c.execute("SELECT build_id, task_id, state, exit_code, started_at, finished_at FROM builds ORDER BY created_at DESC LIMIT 10")
for r in c.fetchall():
    print(r)
