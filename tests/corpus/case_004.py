def list_tables(db):
    table = "records"
    statement = f"SELECT label FROM {table}"
    return db.execute(statement).fetchall()
