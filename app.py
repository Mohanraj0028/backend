import os
import sqlite3
from datetime import timedelta

from dotenv import load_dotenv
from flask import Flask, jsonify, request
from flask_bcrypt import Bcrypt
from flask_cors import CORS
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    jwt_required,
    get_jwt_identity,
)

# -------------------------
# LOAD ENV
# -------------------------
load_dotenv()

# -------------------------
# APP SETUP
# -------------------------
app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})
bcrypt = Bcrypt(app)

# -------------------------
# JWT CONFIG
# -------------------------
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", "dev-secret")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=1)
jwt = JWTManager(app)

# -------------------------
# SQLITE CONFIG
# -------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn





# -------------------------
# INIT DATABASE (YOUR SCHEMA)
# -------------------------
def init_db():
    db = get_db()
    cursor = db.cursor()

    cursor.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        name TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS habits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        icon TEXT NOT NULL,
        color TEXT NOT NULL,
        category TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS habit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        habit_id INTEGER NOT NULL,
        log_date DATE NOT NULL,
        completed INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        UNIQUE (habit_id, log_date),
        FOREIGN KEY (habit_id) REFERENCES habits(id) ON DELETE CASCADE
    );
    """)

    db.commit()
    db.close()


init_db()

# =========================================================
# AUTH
# =========================================================
@app.route("/api/register", methods=["POST"])
def register():
    data = request.json or {}

    email = data.get("email")
    password = data.get("password")
    name = data.get("name")

    if not email or not password:
        return jsonify({"message": "Email and password required"}), 400

    password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute("""
            INSERT INTO users (email, password_hash, name)
            VALUES (?, ?, ?)
        """, (email, password_hash, name))
        db.commit()
    except sqlite3.IntegrityError:
        cursor.close()
        db.close()
        return jsonify({"message": "Email already exists"}), 409

    cursor.close()
    db.close()

    return jsonify({"message": "User registered"}), 201


@app.route("/")
def health():
    return jsonify({"status": "ok", "service": "habit-backend"}), 200



@app.route("/api/login", methods=["POST"])
def login():
    data = request.json or {}

    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"message": "Email and password required"}), 400

    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        SELECT id, email, password_hash, name
        FROM users
        WHERE email = ?
    """, (email,))

    row = cursor.fetchone()
    user = dict(row) if row else None

    cursor.close()
    db.close()

    if not user or not bcrypt.check_password_hash(
        user["password_hash"], password
    ):
        return jsonify({"message": "Invalid credentials"}), 401

    token = create_access_token(identity=user["id"])

    return jsonify({
        "access_token": token,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "name": user["name"]
        }
    }), 200


# =========================================================
# HABITS
# =========================================================
@app.route("/api/habits", methods=["POST"])
@jwt_required()
def create_habit():
    user_id = get_jwt_identity()
    data = request.json or {}

    name = data.get("name")
    icon = data.get("icon")
    color = data.get("color")
    category = data.get("category")

    if not name or not icon or not color:
        return jsonify({"message": "name, icon, color required"}), 400

    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        INSERT INTO habits (user_id, name, icon, color, category)
        VALUES (?, ?, ?, ?, ?)
    """, (user_id, name, icon, color, category))

    db.commit()
    cursor.close()
    db.close()

    return jsonify({"message": "Habit created"}), 201


@app.route("/api/habits", methods=["GET"])
@jwt_required()
def get_habits():
    user_id = get_jwt_identity()

    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        SELECT id, name, icon, color, category, created_at
        FROM habits
        WHERE user_id = ?
        ORDER BY created_at DESC
    """, (user_id,))

    habits = [dict(row) for row in cursor.fetchall()]

    cursor.close()
    db.close()

    return jsonify({"habits": habits}), 200


# =========================================================
# HABIT LOGS
# =========================================================
@app.route("/api/habit-logs/<int:habit_id>", methods=["GET"])
@jwt_required()
def get_habit_logs(habit_id):
    user_id = get_jwt_identity()

    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        SELECT hl.log_date, hl.completed
        FROM habit_logs hl
        JOIN habits h ON h.id = hl.habit_id
        WHERE hl.habit_id = ? AND h.user_id = ?
        ORDER BY hl.log_date
    """, (habit_id, user_id))

    logs = [dict(row) for row in cursor.fetchall()]

    cursor.close()
    db.close()

    return jsonify({"logs": logs}), 200


@app.route("/api/habit-logs", methods=["POST"])
@jwt_required()
def toggle_habit_log():
    user_id = get_jwt_identity()
    data = request.json or {}

    habit_id = data.get("habit_id")
    log_date = data.get("log_date")

    if not habit_id or not log_date:
        return jsonify({"message": "habit_id and log_date required"}), 400

    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        SELECT id FROM habits
        WHERE id = ? AND user_id = ?
    """, (habit_id, user_id))

    if not cursor.fetchone():
        cursor.close()
        db.close()
        return jsonify({"message": "Unauthorized"}), 403

    cursor.execute("""
        INSERT INTO habit_logs (habit_id, log_date, completed)
        VALUES (?, ?, 1)
        ON CONFLICT(habit_id, log_date)
        DO UPDATE SET completed = NOT completed
    """, (habit_id, log_date))

    db.commit()
    cursor.close()
    db.close()

    return jsonify({"message": "Habit log toggled"}), 200


# =========================================================
# RUN
# =========================================================
if __name__ == "__main__":
    app.run(debug=True, port=4444)

