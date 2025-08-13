from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from flask_cors import CORS
from dotenv import load_dotenv
import os

load_dotenv()
#Initialize the Flask app.
app = Flask(__name__)
CORS(app)
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("SQLALCHEMY_DATABASE_URI", "sqlite:///test.db")
app.config["SQLALCHEMY_TRACK_MODIFICATION"] = False

db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    password_hash = db.Column(db.String(128), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

@app.before_request
def create_table():
    db.create_all()
    if not User.query.first():
        user = User(password_hash = generate_password_hash("first_password"))
        db.session.add(user)
        db.session.commit()

@app.route("/api/verify_password", methods=["POST"])
def check_password():
    data = request.get_json()
    password = data.get("password")
    user = User.query.first()
    if not user:
        return jsonify({"error": "No stored password in the database"}), 404
    
    if not password:
        return jsonify({"error": "Password is required"}), 400
    
    if user.check_password(password):
        return jsonify({"success": "Password is correct"}), 200
    else:
        return jsonify({"error": "Password is incorrect"}), 401

@app.route("/api/change_password", methods=["POST"])
def update_password():
    data = request.get_json()
    password = data.get("password")
    user = User.query.first()
    if not user:
        return jsonify({"error": "No stored password in the database"}), 404
    if not password:
        return jsonify({"error": "Password is required"}), 400
    if user.check_password(password):
        return jsonify({"error": "New password cannot be the same as the old password"}), 409

    user.set_password(password)
    db.session.commit()
    return jsonify({"success": "Password changed successfully"}), 200


if __name__ == "__main__":
    port = os.getenv("PORT", 5000)
    app.run(port=port, host="0.0.0.0")