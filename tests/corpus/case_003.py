def build_statement(value):
    return "SELECT * FROM records WHERE label = '%s'" % value


def fetch_record(db, supplied):
    statement = build_statement(supplied)
    return db.execute(statement).fetchall()
