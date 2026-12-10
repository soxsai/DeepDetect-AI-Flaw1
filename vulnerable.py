import os
import pickle
from flask import Flask, request, jsonify

app = Flask(__name__)
UPLOAD_DIR = "static/models"
os.makedirs(UPLOAD_DIR, exist_ok=True)
MODEL_REGISTRY = {}

@app.route("/api/v1/models/upload", methods=["POST"])
def upload_model():
    f = request.files["model"]
    path = os.path.join(UPLOAD_DIR, f.filename)   # trusts client filename
    f.save(path)
    with open(path, "rb") as fh:
        model = pickle.loads(fh.read())           # VULNERABLE
    MODEL_REGISTRY[f.filename] = model
    return jsonify({"status": "ok", "model": f.filename})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)          # localhost only
