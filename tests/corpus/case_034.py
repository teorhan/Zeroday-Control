from flask import Flask, abort
from flask_login import login_required, current_user

app = Flask(__name__)
store = None


@app.post("/admin/remove/<int:record_id>")
@login_required
def remove_record(record_id):
    if not current_user.is_admin:
        abort(403)
    store.delete(record_id)
    return "", 204
