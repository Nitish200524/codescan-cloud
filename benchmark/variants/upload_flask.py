from flask import Flask, request
app = Flask(__name__)

@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    f.save("uploads/" + f.filename)  # VULN: upload
    return "ok"
