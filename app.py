import os
import re
import time
import uuid
from datetime import date, datetime, timedelta
from functools import wraps

import mysql.connector
from mysql.connector import Error
from flask import Flask, jsonify, request, session, url_for
from flask_cors import CORS
from flask_session import Session
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
from mail_service import send_otp_email
from otp_utils import generate_otp, hash_otp

try:
    import razorpay
except ImportError:  # Payment endpoints explain how to install the SDK.
    razorpay = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
load_dotenv(os.path.join(BASE_DIR, ".env"))
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "code@123")
app.config.update(
    SESSION_TYPE="filesystem",
    SESSION_PERMANENT=True,
    PERMANENT_SESSION_LIFETIME=timedelta(days=1),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # Set True behind HTTPS in production.
    SESSION_FILE_DIR=os.path.join(BASE_DIR, "flask_session"),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
)
CORS(app, supports_credentials=True, origins=["http://localhost:5173"])
Session(app)

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", "admin@123"),
    "database": os.getenv("DB_NAME", "rentnest"),
    "port": int(os.getenv("DB_PORT", "3306")),
}
RAZORPAY_KEY_ID = os.getenv("RAZORPAY_KEY_ID", "rzp_test_U57DDMIPpZgmVU")
RAZORPAY_KEY_SECRET = os.getenv("RAZORPAY_KEY_SECRET", "LDieFJ8A4Yub1IUgui6qfQFA")


def get_db():
    return mysql.connector.connect(**DB_CONFIG)


def get_razorpay_client():
    if razorpay is None or not RAZORPAY_KEY_ID or not RAZORPAY_KEY_SECRET:
        raise RuntimeError("Razorpay is not configured. Add RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET to backend/.env.")
    return razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET))


def current_user():
    if not session.get("user_id"):
        return None
    return {"id": session["user_id"], "name": session.get("name"),
            "email": session.get("email"), "role": session.get("role")}


def login_required(role=None):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                return jsonify({"status": "failed", "message": "Please login first."}), 401
            if role and session.get("role") != role:
                return jsonify({"status": "failed", "message": "You are not allowed to access this page."}), 403
            return fn(*args, **kwargs)
        return wrapped
    return decorator


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def property_dict(row):
    return {
        "property_id": row[0], "title": row[1], "description": row[2],
        "address": row[3], "city": row[4], "property_type": row[5],
        "bedrooms": row[6], "bathrooms": row[7], "monthly_rent": float(row[8]),
        "image": url_for("static", filename=f"uploads/{row[9]}", _external=True) if row[9] else "",
        "owner_id": row[10], "owner_name": row[11], "availability": row[12],
    }


PROPERTY_SELECT = """SELECT p.property_id,p.title,p.description,p.address,p.city,p.property_type,
 p.bedrooms,p.bathrooms,p.monthly_rent,p.image_name,p.owner_id,u.name,p.availability
 FROM properties p JOIN users u ON p.owner_id=u.user_id"""


@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "success", "message": "RentNest API is running"}), 200


@app.route("/otp/send", methods=["POST"])
def send_registration_otp():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not email or not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email):
        return jsonify({"status": "failed", "message": "Enter a valid email address."}), 400

    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("SELECT user_id FROM users WHERE email=%s", (email,))
        if cur.fetchone():
            return jsonify({"status": "failed", "message": "This email is already registered."}), 409
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()

    now = time.time()
    if session.get("otp_email") == email and now - session.get("otp_sent_at", 0) < 60:
        return jsonify({"status": "failed", "message": "Please wait 60 seconds before requesting another OTP."}), 429
    otp = generate_otp()
    try:
        send_otp_email(email, otp)
    except Exception as exc:
        app.logger.exception("Could not send verification email")
        return jsonify({"status": "failed", "message": str(exc)}), 500
    session["otp_email"] = email
    session["otp_hash"] = hash_otp(otp)
    session["otp_expires_at"] = now + 300
    session["otp_sent_at"] = now
    session["otp_attempts"] = 0
    session.pop("otp_verified_email", None)
    return jsonify({"status": "success", "message": "OTP sent to your email. It is valid for 5 minutes."}), 200


@app.route("/otp/verify", methods=["POST"])
def verify_registration_otp():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    otp = str(data.get("otp") or "").strip()
    if not email or not re.fullmatch(r"\d{6}", otp):
        return jsonify({"status": "failed", "message": "Enter the six-digit OTP."}), 400
    if session.get("otp_email") != email or not session.get("otp_hash"):
        return jsonify({"status": "failed", "message": "Request a new OTP first."}), 400
    if time.time() > session.get("otp_expires_at", 0):
        session.pop("otp_hash", None)
        return jsonify({"status": "failed", "message": "OTP expired. Please request a new one."}), 400
    attempts = session.get("otp_attempts", 0)
    if attempts >= 5:
        session.pop("otp_hash", None)
        return jsonify({"status": "failed", "message": "Too many incorrect attempts. Request a new OTP."}), 429
    if hash_otp(otp) != session.get("otp_hash"):
        session["otp_attempts"] = attempts + 1
        return jsonify({"status": "failed", "message": "Incorrect OTP. Please try again."}), 400
    session["otp_verified_email"] = email
    session.pop("otp_hash", None)
    session.pop("otp_expires_at", None)
    return jsonify({"status": "success", "message": "Email verified successfully."}), 200


@app.route("/user/create", methods=["POST"])
def usercreate():
    data = request.get_json(silent=True) or {}
    name = (data.get("username") or data.get("name") or "").strip()
    email = (data.get("useremail") or data.get("email") or "").strip().lower()
    password = data.get("userpassword") or data.get("password") or ""
    role = data.get("role", "user")
    if not name or not email or len(password) < 6:
        return jsonify({"status": "failed", "message": "Name, valid email and password (minimum 6 characters) are required."}), 400
    if session.get("otp_verified_email") != email:
        return jsonify({"status": "failed", "message": "Please verify your email with OTP before creating an account."}), 403
    if role not in ("user", "owner"):
        return jsonify({"status": "failed", "message": "Invalid account role."}), 400
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("INSERT INTO users(name,email,password_hash,role) VALUES(%s,%s,%s,%s)",
                    (name, email, generate_password_hash(password), role))
        db.commit()
        session.pop("otp_verified_email", None)
        session.pop("otp_email", None)
        return jsonify({"status": "success", "message": "Registration successful. Please login."}), 201
    except mysql.connector.IntegrityError:
        return jsonify({"status": "failed", "message": "This email is already registered."}), 409
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/user/login", methods=["POST"])
@app.route("/admin/login", methods=["POST"])
def userlogin():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    requested_role = data.get("role") or ("owner" if request.path.startswith("/admin") else "user")
    if not email or not password:
        return jsonify({"status": "failed", "message": "Email and password are required."}), 400
    db = cur = None
    try:
        db = get_db(); cur = db.cursor(dictionary=True)
        cur.execute("SELECT user_id,name,email,password_hash,role FROM users WHERE email=%s AND is_active=1", (email,))
        record = cur.fetchone()
        if not record or not check_password_hash(record["password_hash"], password):
            return jsonify({"status": "failed", "message": "Invalid email or password."}), 401
        if record["role"] != requested_role:
            return jsonify({"status": "failed", "message": f"Please select the {record['role']} login option."}), 403
        session.clear()
        session.permanent = True
        session["user_id"] = record["user_id"]
        session["name"] = record["name"]
        session["email"] = record["email"]
        session["role"] = record["role"]
        user = current_user()
        return jsonify({"status": "success", "message": "Login successful", "user": user,
                        "admin": {"adminid": user["id"], "adminname": user["name"], "adminemail": user["email"]} if user["role"] == "owner" else None}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/auth/me", methods=["GET"])
def auth_me():
    user = current_user()
    return (jsonify({"status": "success", "user": user}), 200) if user else (jsonify({"status": "failed", "message": "Not logged in"}), 401)


@app.route("/user/logout", methods=["POST", "GET"])
def userlogout():
    session.clear()
    return jsonify({"status": "success", "message": "Logout successful."}), 200


@app.route("/properties", methods=["GET"])
def properties():
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        city = request.args.get("city", "").strip()
        search = request.args.get("search", "").strip()
        sql = PROPERTY_SELECT + " WHERE p.availability='available'"
        params = []
        if city:
            sql += " AND p.city LIKE %s"; params.append(f"%{city}%")
        if search:
            sql += " AND (p.title LIKE %s OR p.description LIKE %s OR p.address LIKE %s OR p.city LIKE %s)"
            params.extend([f"%{search}%"] * 4)
        sql += " ORDER BY p.created_at DESC"
        cur.execute(sql, params)
        return jsonify({"status": "success", "properties": [property_dict(r) for r in cur.fetchall()]}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/properties/<int:property_id>", methods=["GET"])
def property_details(property_id):
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute(PROPERTY_SELECT + " WHERE p.property_id=%s", (property_id,))
        row = cur.fetchone()
        return (jsonify({"status": "success", "property": property_dict(row)}), 200) if row else (jsonify({"status": "failed", "message": "Property not found."}), 404)
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/admin/additem", methods=["POST"])
@login_required("owner")
def additem():
    data = request.form if request.form else (request.get_json(silent=True) or {})
    required = ["title", "description", "address", "city", "property_type", "monthly_rent"]
    if any(not str(data.get(k, "")).strip() for k in required):
        return jsonify({"status": "failed", "message": "Please complete all required property fields."}), 400
    image_name = None
    upload = request.files.get("image")
    if upload and upload.filename:
        if not allowed_file(upload.filename):
            return jsonify({"status": "failed", "message": "Upload JPG, PNG or WEBP images only."}), 400
        ext = secure_filename(upload.filename).rsplit(".", 1)[1].lower()
        image_name = f"{uuid.uuid4().hex}.{ext}"
        upload.save(os.path.join(UPLOAD_FOLDER, image_name))
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("""INSERT INTO properties(title,description,address,city,property_type,bedrooms,bathrooms,monthly_rent,image_name,owner_id)
                      VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (data["title"].strip(), data["description"].strip(), data["address"].strip(), data["city"].strip(),
                     data["property_type"], int(data.get("bedrooms") or 1), int(data.get("bathrooms") or 1),
                     float(data["monthly_rent"]), image_name, session["user_id"]))
        db.commit()
        return jsonify({"status": "success", "message": "Property listed successfully.", "property_id": cur.lastrowid}), 201
    except (Error, ValueError) as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/owner/properties", methods=["GET"])
@login_required("owner")
def owner_properties():
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute(PROPERTY_SELECT + " WHERE p.owner_id=%s ORDER BY p.created_at DESC", (session["user_id"],))
        return jsonify({"status": "success", "properties": [property_dict(r) for r in cur.fetchall()]}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/admin/update/<int:property_id>", methods=["PUT"])
@login_required("owner")
def update_property(property_id):
    data = request.get_json(silent=True) or {}
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("""UPDATE properties SET title=%s,description=%s,address=%s,city=%s,property_type=%s,
                      bedrooms=%s,bathrooms=%s,monthly_rent=%s,availability=%s WHERE property_id=%s AND owner_id=%s""",
                    (data.get("title"), data.get("description"), data.get("address"), data.get("city"),
                     data.get("property_type"), int(data.get("bedrooms") or 1), int(data.get("bathrooms") or 1),
                     float(data.get("monthly_rent") or 0), data.get("availability", "available"), property_id, session["user_id"]))
        db.commit()
        if cur.rowcount == 0: return jsonify({"status": "failed", "message": "Property not found or not owned by you."}), 404
        return jsonify({"status": "success", "message": "Property updated."}), 200
    except (Error, ValueError) as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 400
    finally:
        if cur: cur.close()
        if db: db.close()import os
import re
import time
import uuid
from datetime import date, datetime, timedelta
from functools import wraps

import mysql.connector
from mysql.connector import Error
from flask import Flask, jsonify, request, session, url_for
from flask_cors import CORS
from flask_session import Session
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
from mail_service import send_otp_email
from otp_utils import generate_otp, hash_otp

try:
    import razorpay
except ImportError:  # Payment endpoints explain how to install the SDK.
    razorpay = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
load_dotenv(os.path.join(BASE_DIR, ".env"))
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "code@123")
app.config.update(
    SESSION_TYPE="filesystem",
    SESSION_PERMANENT=True,
    PERMANENT_SESSION_LIFETIME=timedelta(days=1),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,  # Set True behind HTTPS in production.
    SESSION_FILE_DIR=os.path.join(BASE_DIR, "flask_session"),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
)
CORS(app, supports_credentials=True, origins=["http://localhost:5173"])
Session(app)

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", "admin@123"),
    "database": os.getenv("DB_NAME", "rentnest"),
    "port": int(os.getenv("DB_PORT", "3306")),
}
RAZORPAY_KEY_ID = os.getenv("RAZORPAY_KEY_ID", "rzp_test_U57DDMIPpZgmVU")
RAZORPAY_KEY_SECRET = os.getenv("RAZORPAY_KEY_SECRET", "LDieFJ8A4Yub1IUgui6qfQFA")


def get_db():
    return mysql.connector.connect(**DB_CONFIG)


def get_razorpay_client():
    if razorpay is None or not RAZORPAY_KEY_ID or not RAZORPAY_KEY_SECRET:
        raise RuntimeError("Razorpay is not configured. Add RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET to backend/.env.")
    return razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET))


def current_user():
    if not session.get("user_id"):
        return None
    return {"id": session["user_id"], "name": session.get("name"),
            "email": session.get("email"), "role": session.get("role")}


def login_required(role=None):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                return jsonify({"status": "failed", "message": "Please login first."}), 401
            if role and session.get("role") != role:
                return jsonify({"status": "failed", "message": "You are not allowed to access this page."}), 403
            return fn(*args, **kwargs)
        return wrapped
    return decorator


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def property_dict(row):
    return {
        "property_id": row[0], "title": row[1], "description": row[2],
        "address": row[3], "city": row[4], "property_type": row[5],
        "bedrooms": row[6], "bathrooms": row[7], "monthly_rent": float(row[8]),
        "image": url_for("static", filename=f"uploads/{row[9]}", _external=True) if row[9] else "",
        "owner_id": row[10], "owner_name": row[11], "availability": row[12],
    }


PROPERTY_SELECT = """SELECT p.property_id,p.title,p.description,p.address,p.city,p.property_type,
 p.bedrooms,p.bathrooms,p.monthly_rent,p.image_name,p.owner_id,u.name,p.availability
 FROM properties p JOIN users u ON p.owner_id=u.user_id"""


@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "success", "message": "RentNest API is running"}), 200


@app.route("/otp/send", methods=["POST"])
def send_registration_otp():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    if not email or not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email):
        return jsonify({"status": "failed", "message": "Enter a valid email address."}), 400

    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("SELECT user_id FROM users WHERE email=%s", (email,))
        if cur.fetchone():
            return jsonify({"status": "failed", "message": "This email is already registered."}), 409
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()

    now = time.time()
    if session.get("otp_email") == email and now - session.get("otp_sent_at", 0) < 60:
        return jsonify({"status": "failed", "message": "Please wait 60 seconds before requesting another OTP."}), 429
    otp = generate_otp()
    try:
        send_otp_email(email, otp)
    except Exception as exc:
        app.logger.exception("Could not send verification email")
        return jsonify({"status": "failed", "message": str(exc)}), 500
    session["otp_email"] = email
    session["otp_hash"] = hash_otp(otp)
    session["otp_expires_at"] = now + 300
    session["otp_sent_at"] = now
    session["otp_attempts"] = 0
    session.pop("otp_verified_email", None)
    return jsonify({"status": "success", "message": "OTP sent to your email. It is valid for 5 minutes."}), 200


@app.route("/otp/verify", methods=["POST"])
def verify_registration_otp():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    otp = str(data.get("otp") or "").strip()
    if not email or not re.fullmatch(r"\d{6}", otp):
        return jsonify({"status": "failed", "message": "Enter the six-digit OTP."}), 400
    if session.get("otp_email") != email or not session.get("otp_hash"):
        return jsonify({"status": "failed", "message": "Request a new OTP first."}), 400
    if time.time() > session.get("otp_expires_at", 0):
        session.pop("otp_hash", None)
        return jsonify({"status": "failed", "message": "OTP expired. Please request a new one."}), 400
    attempts = session.get("otp_attempts", 0)
    if attempts >= 5:
        session.pop("otp_hash", None)
        return jsonify({"status": "failed", "message": "Too many incorrect attempts. Request a new OTP."}), 429
    if hash_otp(otp) != session.get("otp_hash"):
        session["otp_attempts"] = attempts + 1
        return jsonify({"status": "failed", "message": "Incorrect OTP. Please try again."}), 400
    session["otp_verified_email"] = email
    session.pop("otp_hash", None)
    session.pop("otp_expires_at", None)
    return jsonify({"status": "success", "message": "Email verified successfully."}), 200


@app.route("/user/create", methods=["POST"])
def usercreate():
    data = request.get_json(silent=True) or {}
    name = (data.get("username") or data.get("name") or "").strip()
    email = (data.get("useremail") or data.get("email") or "").strip().lower()
    password = data.get("userpassword") or data.get("password") or ""
    role = data.get("role", "user")
    if not name or not email or len(password) < 6:
        return jsonify({"status": "failed", "message": "Name, valid email and password (minimum 6 characters) are required."}), 400
    if session.get("otp_verified_email") != email:
        return jsonify({"status": "failed", "message": "Please verify your email with OTP before creating an account."}), 403
    if role not in ("user", "owner"):
        return jsonify({"status": "failed", "message": "Invalid account role."}), 400
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("INSERT INTO users(name,email,password_hash,role) VALUES(%s,%s,%s,%s)",
                    (name, email, generate_password_hash(password), role))
        db.commit()
        session.pop("otp_verified_email", None)
        session.pop("otp_email", None)
        return jsonify({"status": "success", "message": "Registration successful. Please login."}), 201
    except mysql.connector.IntegrityError:
        return jsonify({"status": "failed", "message": "This email is already registered."}), 409
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/user/login", methods=["POST"])
@app.route("/admin/login", methods=["POST"])
def userlogin():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    requested_role = data.get("role") or ("owner" if request.path.startswith("/admin") else "user")
    if not email or not password:
        return jsonify({"status": "failed", "message": "Email and password are required."}), 400
    db = cur = None
    try:
        db = get_db(); cur = db.cursor(dictionary=True)
        cur.execute("SELECT user_id,name,email,password_hash,role FROM users WHERE email=%s AND is_active=1", (email,))
        record = cur.fetchone()
        if not record or not check_password_hash(record["password_hash"], password):
            return jsonify({"status": "failed", "message": "Invalid email or password."}), 401
        if record["role"] != requested_role:
            return jsonify({"status": "failed", "message": f"Please select the {record['role']} login option."}), 403
        session.clear()
        session.permanent = True
        session["user_id"] = record["user_id"]
        session["name"] = record["name"]
        session["email"] = record["email"]
        session["role"] = record["role"]
        user = current_user()
        return jsonify({"status": "success", "message": "Login successful", "user": user,
                        "admin": {"adminid": user["id"], "adminname": user["name"], "adminemail": user["email"]} if user["role"] == "owner" else None}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/auth/me", methods=["GET"])
def auth_me():
    user = current_user()
    return (jsonify({"status": "success", "user": user}), 200) if user else (jsonify({"status": "failed", "message": "Not logged in"}), 401)


@app.route("/user/logout", methods=["POST", "GET"])
def userlogout():
    session.clear()
    return jsonify({"status": "success", "message": "Logout successful."}), 200


@app.route("/properties", methods=["GET"])
def properties():
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        city = request.args.get("city", "").strip()
        search = request.args.get("search", "").strip()
        sql = PROPERTY_SELECT + " WHERE p.availability='available'"
        params = []
        if city:
            sql += " AND p.city LIKE %s"; params.append(f"%{city}%")
        if search:
            sql += " AND (p.title LIKE %s OR p.description LIKE %s OR p.address LIKE %s OR p.city LIKE %s)"
            params.extend([f"%{search}%"] * 4)
        sql += " ORDER BY p.created_at DESC"
        cur.execute(sql, params)
        return jsonify({"status": "success", "properties": [property_dict(r) for r in cur.fetchall()]}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/properties/<int:property_id>", methods=["GET"])
def property_details(property_id):
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute(PROPERTY_SELECT + " WHERE p.property_id=%s", (property_id,))
        row = cur.fetchone()
        return (jsonify({"status": "success", "property": property_dict(row)}), 200) if row else (jsonify({"status": "failed", "message": "Property not found."}), 404)
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/admin/additem", methods=["POST"])
@login_required("owner")
def additem():
    data = request.form if request.form else (request.get_json(silent=True) or {})
    required = ["title", "description", "address", "city", "property_type", "monthly_rent"]
    if any(not str(data.get(k, "")).strip() for k in required):
        return jsonify({"status": "failed", "message": "Please complete all required property fields."}), 400
    image_name = None
    upload = request.files.get("image")
    if upload and upload.filename:
        if not allowed_file(upload.filename):
            return jsonify({"status": "failed", "message": "Upload JPG, PNG or WEBP images only."}), 400
        ext = secure_filename(upload.filename).rsplit(".", 1)[1].lower()
        image_name = f"{uuid.uuid4().hex}.{ext}"
        upload.save(os.path.join(UPLOAD_FOLDER, image_name))
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("""INSERT INTO properties(title,description,address,city,property_type,bedrooms,bathrooms,monthly_rent,image_name,owner_id)
                      VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (data["title"].strip(), data["description"].strip(), data["address"].strip(), data["city"].strip(),
                     data["property_type"], int(data.get("bedrooms") or 1), int(data.get("bathrooms") or 1),
                     float(data["monthly_rent"]), image_name, session["user_id"]))
        db.commit()
        return jsonify({"status": "success", "message": "Property listed successfully.", "property_id": cur.lastrowid}), 201
    except (Error, ValueError) as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/owner/properties", methods=["GET"])
@login_required("owner")
def owner_properties():
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute(PROPERTY_SELECT + " WHERE p.owner_id=%s ORDER BY p.created_at DESC", (session["user_id"],))
        return jsonify({"status": "success", "properties": [property_dict(r) for r in cur.fetchall()]}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/admin/update/<int:property_id>", methods=["PUT"])
@login_required("owner")
def update_property(property_id):
    data = request.get_json(silent=True) or {}
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("""UPDATE properties SET title=%s,description=%s,address=%s,city=%s,property_type=%s,
                      bedrooms=%s,bathrooms=%s,monthly_rent=%s,availability=%s WHERE property_id=%s AND owner_id=%s""",
                    (data.get("title"), data.get("description"), data.get("address"), data.get("city"),
                     data.get("property_type"), int(data.get("bedrooms") or 1), int(data.get("bathrooms") or 1),
                     float(data.get("monthly_rent") or 0), data.get("availability", "available"), property_id, session["user_id"]))
        db.commit()
        if cur.rowcount == 0: return jsonify({"status": "failed", "message": "Property not found or not owned by you."}), 404
        return jsonify({"status": "success", "message": "Property updated."}), 200
    except (Error, ValueError) as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 400
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/admin/delete/<int:property_id>", methods=["DELETE"])
@login_required("owner")
def delete_property(property_id):
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("DELETE FROM properties WHERE property_id=%s AND owner_id=%s", (property_id, session["user_id"]))
        db.commit()
        if cur.rowcount == 0: return jsonify({"status": "failed", "message": "Property not found or not owned by you."}), 404
        return jsonify({"status": "success", "message": "Property deleted."}), 200
    except Error as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/bookings", methods=["POST"])
@login_required("user")
def create_booking():
    data = request.get_json(silent=True) or {}
    try:
        property_id = int(data.get("property_id")); move_in = date.fromisoformat(data.get("move_in_date", "")); months = int(data.get("months", 1))
        if move_in < date.today() or not 1 <= months <= 24: raise ValueError()
    except (TypeError, ValueError):
        return jsonify({"status": "failed", "message": "Enter a valid future move-in date and 1–24 months duration."}), 400
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("SELECT owner_id,availability FROM properties WHERE property_id=%s", (property_id,))
        prop = cur.fetchone()
        if not prop or prop[1] != "available": return jsonify({"status": "failed", "message": "This property is not available."}), 404
        if prop[0] == session["user_id"]: return jsonify({"status": "failed", "message": "You cannot book your own property."}), 400
        cur.execute("INSERT INTO bookings(property_id,tenant_id,owner_id,move_in_date,duration_months,status) VALUES(%s,%s,%s,%s,%s,'pending')",
                    (property_id, session["user_id"], prop[0], move_in, months))
        db.commit()
        return jsonify({"status": "success", "message": "Booking request sent to the owner for approval.", "booking_id": cur.lastrowid}), 201
    except Error as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


BOOKING_SELECT = """SELECT b.booking_id,b.property_id,p.title,p.city,p.monthly_rent,b.move_in_date,b.duration_months,
 b.status,b.payment_status,u.name,u.email FROM bookings b JOIN properties p ON b.property_id=p.property_id
 JOIN users u ON b.tenant_id=u.user_id"""


def booking_dict(r):
    return {"booking_id": r[0], "property_id": r[1], "property_title": r[2], "city": r[3],
            "monthly_rent": float(r[4]), "move_in_date": r[5].isoformat(), "duration_months": r[6],
            "status": r[7], "payment_status": r[8], "tenant_name": r[9], "tenant_email": r[10]}


@app.route("/user/bookings", methods=["GET"])
@login_required("user")
def user_bookings():
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute(BOOKING_SELECT + " WHERE b.tenant_id=%s ORDER BY b.created_at DESC", (session["user_id"],))
        return jsonify({"status": "success", "bookings": [booking_dict(r) for r in cur.fetchall()]}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/owner/bookings", methods=["GET"])
@login_required("owner")
def owner_bookings():
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute(BOOKING_SELECT + " WHERE b.owner_id=%s ORDER BY b.created_at DESC", (session["user_id"],))
        return jsonify({"status": "success", "bookings": [booking_dict(r) for r in cur.fetchall()]}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/owner/bookings/<int:booking_id>/approve", methods=["PUT"])
@login_required("owner")
def approve_booking(booking_id):
    return update_booking_status(booking_id, "approved")


@app.route("/owner/bookings/<int:booking_id>/reject", methods=["PUT"])
@login_required("owner")
def reject_booking(booking_id):
    return update_booking_status(booking_id, "rejected")


def update_booking_status(booking_id, status):
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        if status == "approved":
            # A property can have only one approved active rental in this starter project.
            cur.execute("SELECT property_id FROM bookings WHERE booking_id=%s AND owner_id=%s AND status='pending'",
                        (booking_id, session["user_id"]))
            pending = cur.fetchone()
            if not pending:
                return jsonify({"status": "failed", "message": "Pending booking not found."}), 404
            cur.execute("SELECT booking_id FROM bookings WHERE property_id=%s AND status='approved' AND booking_id<>%s",
                        (pending[0], booking_id))
            if cur.fetchone():
                return jsonify({"status": "failed", "message": "This property already has an approved booking."}), 409
        cur.execute("UPDATE bookings SET status=%s WHERE booking_id=%s AND owner_id=%s AND status='pending'",
                    (status, booking_id, session["user_id"]))
        if cur.rowcount == 0: return jsonify({"status": "failed", "message": "Pending booking not found."}), 404
        if status == "approved":
            cur.execute("UPDATE properties SET availability='unavailable' WHERE property_id=%s", (pending[0],))
        db.commit()
        return jsonify({"status": "success", "message": f"Booking {status} successfully."}), 200
    except Error as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/payment", methods=["POST"])
@login_required("user")
def payment():
    data = request.get_json(silent=True) or {}
    try: booking_id = int(data.get("booking_id"))
    except (TypeError, ValueError): return jsonify({"status": "failed", "message": "Booking ID is required."}), 400
    db = cur = None
    try:
        db = get_db(); cur = db.cursor(dictionary=True)
        cur.execute("""SELECT b.booking_id,b.status,b.payment_status,p.monthly_rent,b.duration_months
                      FROM bookings b JOIN properties p ON p.property_id=b.property_id
                      WHERE b.booking_id=%s AND b.tenant_id=%s""", (booking_id, session["user_id"]))
        booking = cur.fetchone()
        if not booking: return jsonify({"status": "failed", "message": "Booking not found."}), 404
        if booking["status"] != "approved": return jsonify({"status": "failed", "message": "Payment is available only after the owner approves your booking."}), 400
        if booking["payment_status"] == "paid": return jsonify({"status": "failed", "message": "This booking is already paid."}), 409
        amount_rupees = float(booking["monthly_rent"])  # one-month advance
        amount_paise = int(round(amount_rupees * 100))
        client = get_razorpay_client()
        rz_order = client.order.create({"amount": amount_paise, "currency": "INR", "receipt": f"rentnest_{booking_id}"})
        cur.execute("UPDATE bookings SET razorpay_order_id=%s,advance_amount=%s WHERE booking_id=%s",
                    (rz_order["id"], amount_rupees, booking_id))
        db.commit()
        return jsonify({"status": "success", "razorpay_key": RAZORPAY_KEY_ID,
                        "order": {"order_id": rz_order["id"], "amount": rz_order["amount"], "currency": rz_order["currency"]},
                        "booking_id": booking_id, "amount_rupees": amount_rupees}), 200
    except Exception as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/payment/verify", methods=["POST"])
@login_required("user")
def paymentverify():
    data = request.get_json(silent=True) or {}
    booking_id = data.get("booking_id")
    order_id = data.get("razorpay_order_id")
    payment_id = data.get("razorpay_payment_id")
    signature = data.get("razorpay_signature")
    if not all([booking_id, order_id, payment_id, signature]):
        return jsonify({"status": "failed", "message": "Payment verification details are incomplete."}), 400
    db = cur = None
    try:
        client = get_razorpay_client()
        client.utility.verify_payment_signature({"razorpay_order_id": order_id,
            "razorpay_payment_id": payment_id, "razorpay_signature": signature})
        db = get_db(); cur = db.cursor()
        cur.execute("UPDATE bookings SET payment_status='paid',razorpay_payment_id=%s WHERE booking_id=%s AND tenant_id=%s AND razorpay_order_id=%s AND status='approved' AND payment_status='unpaid'",
                    (payment_id, booking_id, session["user_id"], order_id))
        db.commit()
        if cur.rowcount == 0: return jsonify({"status": "failed", "message": "Booking/payment could not be matched or was already paid."}), 409
        return jsonify({"status": "success", "message": "Payment verified successfully. Your rental advance is paid."}), 200
    except Exception as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": f"Payment verification failed: {str(exc)}"}), 400
    finally:
        if cur: cur.close()
        if db: db.close()


if __name__ == "__main__":
    app.run()



@app.route("/admin/delete/<int:property_id>", methods=["DELETE"])
@login_required("owner")
def delete_property(property_id):
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("DELETE FROM properties WHERE property_id=%s AND owner_id=%s", (property_id, session["user_id"]))
        db.commit()
        if cur.rowcount == 0: return jsonify({"status": "failed", "message": "Property not found or not owned by you."}), 404
        return jsonify({"status": "success", "message": "Property deleted."}), 200
    except Error as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/bookings", methods=["POST"])
@login_required("user")
def create_booking():
    data = request.get_json(silent=True) or {}
    try:
        property_id = int(data.get("property_id")); move_in = date.fromisoformat(data.get("move_in_date", "")); months = int(data.get("months", 1))
        if move_in < date.today() or not 1 <= months <= 24: raise ValueError()
    except (TypeError, ValueError):
        return jsonify({"status": "failed", "message": "Enter a valid future move-in date and 1–24 months duration."}), 400
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute("SELECT owner_id,availability FROM properties WHERE property_id=%s", (property_id,))
        prop = cur.fetchone()
        if not prop or prop[1] != "available": return jsonify({"status": "failed", "message": "This property is not available."}), 404
        if prop[0] == session["user_id"]: return jsonify({"status": "failed", "message": "You cannot book your own property."}), 400
        cur.execute("INSERT INTO bookings(property_id,tenant_id,owner_id,move_in_date,duration_months,status) VALUES(%s,%s,%s,%s,%s,'pending')",
                    (property_id, session["user_id"], prop[0], move_in, months))
        db.commit()
        return jsonify({"status": "success", "message": "Booking request sent to the owner for approval.", "booking_id": cur.lastrowid}), 201
    except Error as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


BOOKING_SELECT = """SELECT b.booking_id,b.property_id,p.title,p.city,p.monthly_rent,b.move_in_date,b.duration_months,
 b.status,b.payment_status,u.name,u.email FROM bookings b JOIN properties p ON b.property_id=p.property_id
 JOIN users u ON b.tenant_id=u.user_id"""


def booking_dict(r):
    return {"booking_id": r[0], "property_id": r[1], "property_title": r[2], "city": r[3],
            "monthly_rent": float(r[4]), "move_in_date": r[5].isoformat(), "duration_months": r[6],
            "status": r[7], "payment_status": r[8], "tenant_name": r[9], "tenant_email": r[10]}


@app.route("/user/bookings", methods=["GET"])
@login_required("user")
def user_bookings():
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute(BOOKING_SELECT + " WHERE b.tenant_id=%s ORDER BY b.created_at DESC", (session["user_id"],))
        return jsonify({"status": "success", "bookings": [booking_dict(r) for r in cur.fetchall()]}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/owner/bookings", methods=["GET"])
@login_required("owner")
def owner_bookings():
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        cur.execute(BOOKING_SELECT + " WHERE b.owner_id=%s ORDER BY b.created_at DESC", (session["user_id"],))
        return jsonify({"status": "success", "bookings": [booking_dict(r) for r in cur.fetchall()]}), 200
    except Error as exc:
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/owner/bookings/<int:booking_id>/approve", methods=["PUT"])
@login_required("owner")
def approve_booking(booking_id):
    return update_booking_status(booking_id, "approved")


@app.route("/owner/bookings/<int:booking_id>/reject", methods=["PUT"])
@login_required("owner")
def reject_booking(booking_id):
    return update_booking_status(booking_id, "rejected")


def update_booking_status(booking_id, status):
    db = cur = None
    try:
        db = get_db(); cur = db.cursor()
        if status == "approved":
            # A property can have only one approved active rental in this starter project.
            cur.execute("SELECT property_id FROM bookings WHERE booking_id=%s AND owner_id=%s AND status='pending'",
                        (booking_id, session["user_id"]))
            pending = cur.fetchone()
            if not pending:
                return jsonify({"status": "failed", "message": "Pending booking not found."}), 404
            cur.execute("SELECT booking_id FROM bookings WHERE property_id=%s AND status='approved' AND booking_id<>%s",
                        (pending[0], booking_id))
            if cur.fetchone():
                return jsonify({"status": "failed", "message": "This property already has an approved booking."}), 409
        cur.execute("UPDATE bookings SET status=%s WHERE booking_id=%s AND owner_id=%s AND status='pending'",
                    (status, booking_id, session["user_id"]))
        if cur.rowcount == 0: return jsonify({"status": "failed", "message": "Pending booking not found."}), 404
        if status == "approved":
            cur.execute("UPDATE properties SET availability='unavailable' WHERE property_id=%s", (pending[0],))
        db.commit()
        return jsonify({"status": "success", "message": f"Booking {status} successfully."}), 200
    except Error as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/payment", methods=["POST"])
@login_required("user")
def payment():
    data = request.get_json(silent=True) or {}
    try: booking_id = int(data.get("booking_id"))
    except (TypeError, ValueError): return jsonify({"status": "failed", "message": "Booking ID is required."}), 400
    db = cur = None
    try:
        db = get_db(); cur = db.cursor(dictionary=True)
        cur.execute("""SELECT b.booking_id,b.status,b.payment_status,p.monthly_rent,b.duration_months
                      FROM bookings b JOIN properties p ON p.property_id=b.property_id
                      WHERE b.booking_id=%s AND b.tenant_id=%s""", (booking_id, session["user_id"]))
        booking = cur.fetchone()
        if not booking: return jsonify({"status": "failed", "message": "Booking not found."}), 404
        if booking["status"] != "approved": return jsonify({"status": "failed", "message": "Payment is available only after the owner approves your booking."}), 400
        if booking["payment_status"] == "paid": return jsonify({"status": "failed", "message": "This booking is already paid."}), 409
        amount_rupees = float(booking["monthly_rent"])  # one-month advance
        amount_paise = int(round(amount_rupees * 100))
        client = get_razorpay_client()
        rz_order = client.order.create({"amount": amount_paise, "currency": "INR", "receipt": f"rentnest_{booking_id}"})
        cur.execute("UPDATE bookings SET razorpay_order_id=%s,advance_amount=%s WHERE booking_id=%s",
                    (rz_order["id"], amount_rupees, booking_id))
        db.commit()
        return jsonify({"status": "success", "razorpay_key": RAZORPAY_KEY_ID,
                        "order": {"order_id": rz_order["id"], "amount": rz_order["amount"], "currency": rz_order["currency"]},
                        "booking_id": booking_id, "amount_rupees": amount_rupees}), 200
    except Exception as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": str(exc)}), 500
    finally:
        if cur: cur.close()
        if db: db.close()


@app.route("/payment/verify", methods=["POST"])
@login_required("user")
def paymentverify():
    data = request.get_json(silent=True) or {}
    booking_id = data.get("booking_id")
    order_id = data.get("razorpay_order_id")
    payment_id = data.get("razorpay_payment_id")
    signature = data.get("razorpay_signature")
    if not all([booking_id, order_id, payment_id, signature]):
        return jsonify({"status": "failed", "message": "Payment verification details are incomplete."}), 400
    db = cur = None
    try:
        client = get_razorpay_client()
        client.utility.verify_payment_signature({"razorpay_order_id": order_id,
            "razorpay_payment_id": payment_id, "razorpay_signature": signature})
        db = get_db(); cur = db.cursor()
        cur.execute("UPDATE bookings SET payment_status='paid',razorpay_payment_id=%s WHERE booking_id=%s AND tenant_id=%s AND razorpay_order_id=%s AND status='approved' AND payment_status='unpaid'",
                    (payment_id, booking_id, session["user_id"], order_id))
        db.commit()
        if cur.rowcount == 0: return jsonify({"status": "failed", "message": "Booking/payment could not be matched or was already paid."}), 409
        return jsonify({"status": "success", "message": "Payment verified successfully. Your rental advance is paid."}), 200
    except Exception as exc:
        if db: db.rollback()
        return jsonify({"status": "failed", "message": f"Payment verification failed: {str(exc)}"}), 400
    finally:
        if cur: cur.close()
        if db: db.close()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
