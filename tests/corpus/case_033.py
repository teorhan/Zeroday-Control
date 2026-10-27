from flask import Flask

app = Flask(__name__)
store = None


@app.post("/admin/remove/<int:record_id>")
def remove_record(record_id):
    store.delete(record_id)
    return "", 204
