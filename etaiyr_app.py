import os, secrets, hashlib, json, re
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, redirect, url_for, session, flash, render_template_string
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from sqlalchemy import inspect, text

load_dotenv()
app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "CHANGE-ME-BEFORE-DEPLOYMENT")
db_url = os.getenv("DATABASE_URL", "sqlite:///etaiyr.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db = SQLAlchemy(app)
@app.route("/")
def home():
    return redirect(url_for("login"))
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    login = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(160), default="")
    role = db.Column(db.String(20), default="citizen")
    blocked = db.Column(db.Boolean, default=False)
    must_change_password = db.Column(db.Boolean, default=False)
    otp_method = db.Column(db.String(20), default="")
    otp_destination = db.Column(db.String(160), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Setting(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(80), unique=True, nullable=False)
    value = db.Column(db.String(255), default="")

class Application(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    title = db.Column(db.String(160), nullable=False)
    application_type = db.Column(db.String(40), default="general")
    status = db.Column(db.String(40), default="Принято")
    review_reason = db.Column(db.String(500), default="")
    business_name = db.Column(db.String(160), default="")
    business_type = db.Column(db.String(100), default="")
    business_description = db.Column(db.String(1000), default="")
    business_address = db.Column(db.String(250), default="")
    created_business_id = db.Column(db.Integer, db.ForeignKey("business.id"), nullable=True)
