def fetch_record(db, value):
    return db.execute("SELECT * FROM records WHERE label = ?", (value,)).fetchall()
