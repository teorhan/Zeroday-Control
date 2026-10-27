def fetch_record(db, value):
    statement = f"SELECT * FROM records WHERE label = '{value}'"
    return db.execute(statement).fetchall()
