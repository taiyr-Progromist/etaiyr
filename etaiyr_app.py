import os, secrets, hashlib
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
    user = db.relationship("User")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Business(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(30), unique=True, nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    name = db.Column(db.String(160), nullable=False)
    business_type = db.Column(db.String(100), default="")
    description = db.Column(db.String(1000), default="")
    address = db.Column(db.String(250), default="")
    active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class TaxEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    description = db.Column(db.String(160), nullable=False)
    amount = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class CitizenPassport(db.Model):
    """Digital RT passport; it can exist before the citizen has an eTaiyr account."""
    id = db.Column(db.Integer, primary_key=True)
    passport_number = db.Column(db.String(30), unique=True, nullable=False)
    full_name = db.Column(db.String(160), nullable=False)
    birth_date = db.Column(db.String(20), default="")
    city = db.Column(db.String(100), default="")
    address = db.Column(db.String(250), default="")
    photo_url = db.Column(db.String(500), default="")
    linked_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), unique=True, nullable=True)
    linked_user = db.relationship("User", foreign_keys=[linked_user_id])
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

def get_setting(key, default=""):
    item = Setting.query.filter_by(key=key).first()
    return item.value if item else default

def set_setting(key, value):
    item = Setting.query.filter_by(key=key).first()
    if not item:
        item = Setting(key=key)
        db.session.add(item)
    item.value = value

def current_user():
    return db.session.get(User, session.get("user_id")) if session.get("user_id") else None

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u or u.role != "admin":
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

PAGE = """
<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>eTaiyr — Электронное правительство</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:Arial,sans-serif;background:#f2f6fc;color:#172b4d}
header{background:#0756a5;color:white;padding:18px 5%;display:flex;justify-content:space-between;align-items:center}
.brand{font-size:23px;font-weight:bold}.sub{font-size:12px;opacity:.85}
main{max-width:980px;margin:28px auto;padding:0 16px}.card{background:white;border-radius:14px;padding:22px;margin:14px 0;box-shadow:0 4px 18px #1231}
h1{font-size:25px}h2{font-size:19px;color:#0756a5}input,select,button{width:100%;padding:12px;margin:7px 0;border:1px solid #cbd7e6;border-radius:8px;font-size:15px}
button{background:#0867bd;color:white;border:0;font-weight:bold;cursor:pointer}a{color:#0756a5}nav a{margin-right:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}.tile{padding:18px;background:#eef5ff;border-radius:10px}
.notice{background:#fff3cd;padding:12px;border-radius:8px}.msg{color:#9b2525}
small{color:#61738a}@media(max-width:600px){header{padding:14px;display:block}.brand{margin-bottom:5px}main{margin:15px auto}.card{padding:16px}}
</style></head><body><header><div><div class="brand">eTaiyr</div><div class="sub">Электронное правительство Республики Тайыр</div></div>
<div>{% if user %}<a style="color:white" href="/logout">Выйти</a>{% endif %}</div></header><main>
{% with messages=get_flashed_messages() %}{% for m in messages %}<div class="card msg">{{m}}</div>{% endfor %}{% endwith %}
""" + "{{ content|safe }}" + """
</main></body></html>
"""

def page(content, **ctx):
    return render_template_string(PAGE, content=render_template_string(content, **ctx), user=current_user())

@app.route("/")
def home():
    u = current_user()
    return redirect(url_for("dashboard") if u else url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        login_name = request.form.get("login","").strip()
        password = request.form.get("password","")
        u = User.query.filter_by(login=login_name).first()
        if not u or not check_password_hash(u.password_hash, password) or u.blocked:
            flash("Неверный логин или пароль либо аккаунт заблокирован.")
        else:
            session.clear()
            session["pending_user_id"] = u.id
            # Одноразовый первоначальный вход администратора без OTP.
            if u.role == "admin" and get_setting("admin_setup_done") != "yes":
                session["user_id"] = u.id
                session.pop("pending_user_id", None)
                return redirect(url_for("first_setup"))
            session["otp_method_pending"] = True
            return redirect(url_for("choose_otp"))
    return page("""<div class="card"><h1>Вход в eTaiyr</h1><p>Введите данные аккаунта.</p>
<form method="post"><input name="login" placeholder="Логин" required autocomplete="username">
<input name="password" type="password" placeholder="Пароль" required autocomplete="current-password">
<button>Продолжить</button></form><small>Аккаунты граждан создаёт главный администратор RT.</small></div>""")

@app.route("/choose-otp", methods=["GET","POST"])
def choose_otp():
    uid = session.get("pending_user_id")
    u = db.session.get(User, uid) if uid else None
    if not u: return redirect(url_for("login"))
    if request.method == "POST":
        method = request.form.get("method","")
        allowed = [x for x in get_setting("allowed_methods","telegram,whatsapp,sms").split(",") if x]
        if method not in allowed:
            flash("Этот способ подтверждения не разрешён.")
        else:
            session["otp_method"] = method
            # Реальная отправка подключается после настройки провайдера.
            code = f"{secrets.randbelow(1000000):06d}"
            session["otp_hash"] = hashlib.sha256(code.encode()).hexdigest()
            session["otp_expiry"] = (datetime.utcnow()+timedelta(minutes=5)).timestamp()
            print(f"[DEV ONLY] eTaiyr OTP for {u.login}: {code}")
            flash("Для разработки код выведен в консоль сервера. В рабочей версии он будет отправляться через подключённый сервис.")
            return redirect(url_for("verify_otp"))
    allowed = [x for x in get_setting("allowed_methods","telegram,whatsapp,sms").split(",") if x]
    return page("""<div class="card"><h1>Подтверждение входа</h1><p>Выберите способ получения кода.</p>
<form method="post"><select name="method">{% for x in allowed %}<option value="{{x}}">{{x|capitalize}}</option>{% endfor %}</select>
<p><small>Получатель: {{destination or 'Не настроен — обратитесь к администратору'}}</small></p><button>Отправить код</button></form></div>""",
allowed=allowed, destination=u.otp_destination)

@app.route("/verify", methods=["GET","POST"])
def verify_otp():
    if not session.get("pending_user_id"): return redirect(url_for("login"))
    if request.method == "POST":
        code = request.form.get("code","")
        expected = session.get("otp_hash","")
        if datetime.utcnow().timestamp() > session.get("otp_expiry",0):
            flash("Срок действия кода истёк. Начните вход заново.")
        elif hashlib.sha256(code.encode()).hexdigest() == expected and len(code)==6:
            session["user_id"] = session.pop("pending_user_id")
            for k in ["otp_hash","otp_expiry","otp_method","otp_method_pending"]: session.pop(k,None)
            return redirect(url_for("dashboard"))
        else: flash("Неверный код.")
    return page("""<div class="card"><h1>Введите код</h1><form method="post"><input name="code" inputmode="numeric" maxlength="6" placeholder="6-значный код" required><button>Подтвердить</button></form></div>""")

@app.route("/first-setup", methods=["GET","POST"])
@login_required
def first_setup():
    u=current_user()
    if u.role!="admin" or get_setting("admin_setup_done")=="yes": return redirect(url_for("dashboard"))
    if request.method=="POST":
        methods=",".join(request.form.getlist("methods"))
        set_setting("allowed_methods", methods)
        set_setting("admin_whatsapp", request.form.get("whatsapp","").strip())
        set_setting("admin_telegram", request.form.get("telegram","").strip())
        set_setting("admin_sms", request.form.get("sms","").strip())
        set_setting("admin_setup_done","yes")
        db.session.commit()
        flash("Первоначальная настройка сохранена. Теперь вход администратора будет требовать код.")
        return redirect(url_for("dashboard"))
    return page("""<div class="card"><h1>Первоначальная настройка eTaiyr</h1><div class="notice">Вы вошли как главный администратор без кода. Настройте каналы и адреса. Не вводите реальные данные, пока не подключены защищённые провайдеры.</div>
<form method="post"><h2>Разрешённые способы</h2>
{% for x in ['telegram','whatsapp','sms'] %}<label><input style="width:auto" type="checkbox" name="methods" value="{{x}}" checked> {{x|capitalize}}</label><br>{% endfor %}
<h2>Куда отправлять коды администратора</h2>
<input name="telegram" placeholder="Telegram chat ID / получатель">
<input name="whatsapp" placeholder="WhatsApp номер">
<input name="sms" placeholder="Номер телефона для SMS">
<button>Сохранить настройки</button></form></div>""")

@app.route("/dashboard")
@login_required
def dashboard():
    u=current_user()
    if u.must_change_password: return redirect(url_for("change_password"))
    if u.role=="admin":
        return page("""<div class="card"><h1>Панель главного администратора RT</h1><nav><a href="/admin">Управление гражданами</a><a href="/admin/passports">Электронные паспорта</a><a href="/admin/settings">Настройки</a></nav></div>
<div class="grid"><div class="tile"><h2>Граждане</h2><p>{{count}} аккаунтов</p></div><div class="tile"><h2>Заявки</h2><p><a href="/admin/applications">Рассмотрение заявок</a> · {{pending}} ожидают</p></div><div class="tile"><h2>Бизнесы</h2><p>{{business_count}} зарегистрировано</p></div><div class="tile"><h2>Безопасность</h2><p>Настройки входа и подтверждения</p></div></div>""",count=User.query.filter_by(role="citizen").count(),pending=Application.query.filter_by(status="На рассмотрении").count(),business_count=Business.query.filter_by(active=True).count())
    return page("""<div class="card"><h1>Личный кабинет гражданина</h1><p>Добро пожаловать, {{u.full_name or u.login}}!</p><div class="grid">
<div class="tile"><h2>Цифровой паспорт</h2><p><a href="/passport">Открыть мой паспорт</a></p></div><div class="tile"><h2>Бизнес</h2><p><a href="/business">Мои бизнесы и открытие бизнеса</a></p></div><div class="tile"><h2>Государственные услуги</h2><p>Доступные сервисы</p></div><div class="tile"><h2>Заявления</h2><p><a href="/applications">Мои заявления</a></p></div>{% if businesses %}<div class="tile"><h2>Налоги</h2><p><a href="/taxes">Баланс и платежи</a></p></div>{% endif %}</div></div>""",u=u,businesses=Business.query.filter_by(owner_id=u.id,active=True).all())

@app.route("/change-password", methods=["GET","POST"])
@login_required
def change_password():
    u=current_user()
    if request.method=="POST":
        p=request.form.get("password","")
        if len(p)<10: flash("Пароль должен содержать не менее 10 символов.")
        else:
            u.password_hash=generate_password_hash(p)
            u.must_change_password=False
            db.session.commit()
            return redirect(url_for("dashboard"))
    return page("""<div class="card"><h1>Смените временный пароль</h1><form method="post"><input type="password" name="password" minlength="10" placeholder="Новый пароль" required><button>Сохранить</button></form></div>""")

@app.route("/admin", methods=["GET","POST"])
@admin_required
def admin():
    if request.method=="POST":
        login_name=request.form.get("login","").strip()
        password=request.form.get("password","")
        full_name=request.form.get("full_name","").strip()
        if not login_name or len(password)<10:
            flash("Укажите логин и пароль минимум из 10 символов.")
        elif User.query.filter_by(login=login_name).first():
            flash("Такой логин уже существует.")
        else:
            db.session.add(User(login=login_name,password_hash=generate_password_hash(password),full_name=full_name,role="citizen",must_change_password=True))
            db.session.commit()
            flash("Аккаунт гражданина создан. Передайте ему логин и временный пароль безопасным способом.")
    users=User.query.filter_by(role="citizen").order_by(User.id.desc()).all()
    return page("""<div class="card"><h1>Управление гражданами</h1><form method="post"><input name="full_name" placeholder="ФИО гражданина"><input name="login" placeholder="Новый логин" required><input name="password" type="password" placeholder="Временный пароль (10+ символов)" required><button>Создать аккаунт</button></form></div>
<div class="card"><h2>Список граждан</h2>{% for x in users %}<p><b>{{x.full_name or x.login}}</b> — {{x.login}} — {% if x.blocked %}Заблокирован{% else %}Активен{% endif %}
<form style="display:inline" method="post" action="/admin/toggle/{{x.id}}"><button style="width:auto;padding:7px 12px">{% if x.blocked %}Разблокировать{% else %}Заблокировать{% endif %}</button></form></p>{% else %}<p>Граждан пока нет.</p>{% endfor %}</div>""",users=users)

@app.route("/admin/passports", methods=["GET", "POST"])
@admin_required
def admin_passports():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        birth_date = request.form.get("birth_date", "").strip()
        city = request.form.get("city", "").strip()
        address = request.form.get("address", "").strip()
        photo_url = request.form.get("photo_url", "").strip()
        if not full_name or not birth_date or not city:
            flash("Укажите ФИО, дату рождения и город.")
        else:
            passport = CitizenPassport(
                passport_number="PENDING-" + secrets.token_hex(6).upper(),
                full_name=full_name,
                birth_date=birth_date,
                city=city,
                address=address,
                photo_url=photo_url[:500],
            )
            db.session.add(passport)
            db.session.flush()
            passport.passport_number = f"RT-PAS-{passport.id:06d}"
            db.session.commit()
            flash(f"Паспорт {passport.passport_number} выдан. Аккаунт eTaiyr для этого не требуется.")
        return redirect(url_for("admin_passports"))

    passports = CitizenPassport.query.order_by(CitizenPassport.id.desc()).all()
    citizens = User.query.filter_by(role="citizen").order_by(User.full_name.asc()).all()
    return page("""<div class="card"><h1>Электронные паспорта RT</h1>
<p>Можно выдать паспорт человеку, у которого ещё нет аккаунта eTaiyr.</p>
<form method="post"><input name="full_name" maxlength="160" placeholder="ФИО гражданина" required>
<label>Дата рождения</label><input type="date" name="birth_date" required>
<input name="city" maxlength="100" placeholder="Город" required>
<input name="address" maxlength="250" placeholder="Адрес проживания">
<input name="photo_url" maxlength="500" placeholder="Ссылка на фотографию (необязательно)">
<button>Выдать электронный паспорт</button></form></div>
<div class="card"><h2>Реестр паспортов</h2>
{% for p in passports %}<div class="tile"><h2>{{p.full_name}}</h2>
<p><b>Номер:</b> {{p.passport_number}}<br><b>Дата рождения:</b> {{p.birth_date}}<br><b>Город:</b> {{p.city}}<br><b>Адрес:</b> {{p.address or 'Не указан'}}</p>
{% if p.photo_url %}<p><a href="{{p.photo_url}}" target="_blank" rel="noopener">Открыть фотографию</a></p>{% endif %}
{% if p.linked_user %}<p>Привязан к аккаунту: {{p.linked_user.login}}</p>{% else %}<form method="post" action="/admin/passports/{{p.id}}/link"><select name="user_id" required><option value="">Выберите аккаунт для привязки</option>{% for c in citizens %}<option value="{{c.id}}">{{c.full_name or c.login}} — {{c.login}}</option>{% endfor %}</select><button>Привязать аккаунт</button></form><small>Если человек пока не зарегистрирован, оставьте паспорт без привязки.</small>{% endif %}</div>{% else %}<p>Паспорта пока не выданы.</p>{% endfor %}</div>""", passports=passports, citizens=citizens)

@app.route("/admin/passports/<int:passport_id>/link", methods=["POST"])
@admin_required
def link_passport(passport_id):
    passport = db.session.get(CitizenPassport, passport_id)
    user_id = request.form.get("user_id", type=int)
    citizen = db.session.get(User, user_id) if user_id else None
    if not passport:
        return "Паспорт не найден", 404
    if not citizen or citizen.role != "citizen":
        flash("Выберите существующий аккаунт гражданина.")
    elif passport.linked_user_id:
        flash("Этот паспорт уже привязан к аккаунту.")
    elif CitizenPassport.query.filter_by(linked_user_id=citizen.id).first():
        flash("У этого аккаунта уже есть привязанный паспорт.")
    else:
        passport.linked_user_id = citizen.id
        db.session.commit()
        flash("Паспорт привязан к аккаунту гражданина.")
    return redirect(url_for("admin_passports"))

@app.route("/passport")
@login_required
def citizen_passport():
    u = current_user()
    passport = CitizenPassport.query.filter_by(linked_user_id=u.id).first()
    if not passport:
        return page("""<div class="card"><h1>Электронный паспорт</h1><p>Паспорт ещё не привязан к вашему аккаунту. Обратитесь к администратору RT.</p></div>""")
    return page("""<div class="card"><h1>Электронный паспорт Республики Тайыр</h1>
<p><b>Номер паспорта:</b> {{p.passport_number}}</p><p><b>ФИО:</b> {{p.full_name}}</p>
<p><b>Дата рождения:</b> {{p.birth_date}}</p><p><b>Город:</b> {{p.city}}</p>
<p><b>Адрес:</b> {{p.address or 'Не указан'}}</p>
{% if p.photo_url %}<p><img src="{{p.photo_url}}" alt="Фотография для паспорта" style="max-width:180px;border-radius:10px"></p>{% endif %}
<small>Цифровой документ внутренней системы Республики Тайыр. Не является государственным документом Республики Казахстан.</small></div>""", p=passport)

@app.route("/admin/toggle/<int:user_id>", methods=["POST"])
@admin_required
def toggle_user(user_id):
    u=db.session.get(User,user_id)
    if u and u.role=="citizen":
        u.blocked=not u.blocked
        db.session.commit()
    return redirect(url_for("admin"))

@app.route("/admin/settings", methods=["GET","POST"])
@admin_required
def admin_settings():
    if request.method=="POST":
        set_setting("allowed_methods", ",".join(request.form.getlist("methods")))
        db.session.commit()
        flash("Настройки сохранены.")
    allowed=get_setting("allowed_methods","telegram,whatsapp,sms").split(",")
    return page("""<div class="card"><h1>Настройки безопасности</h1><form method="post">{% for x in ['telegram','whatsapp','sms'] %}<label><input style="width:auto" type="checkbox" name="methods" value="{{x}}" {% if x in allowed %}checked{% endif %}> {{x|capitalize}}</label><br>{% endfor %}<button>Сохранить</button></form></div>""",allowed=allowed)

@app.route("/business", methods=["GET","POST"])
@login_required
def business_portal():
    u=current_user()
    if u.role != "citizen": return redirect(url_for("dashboard"))
    if request.method=="POST":
        if get_setting("business_applications_enabled", "yes") != "yes":
            flash("Приём заявок на открытие бизнеса временно закрыт.")
        else:
            name=request.form.get("business_name", "").strip()
            kind=request.form.get("business_type", "").strip()
            description=request.form.get("description", "").strip()
            address=request.form.get("address", "").strip()
            if not name or not kind or not address:
                flash("Заполните название, тип и адрес бизнеса.")
            elif Application.query.filter_by(user_id=u.id, application_type="business", status="На рассмотрении").first():
                flash("У вас уже есть заявка на открытие бизнеса на рассмотрении.")
            else:
                item=Application(user_id=u.id,title="Открытие бизнеса: "+name,
                    application_type="business",status="На рассмотрении",
                    business_name=name,business_type=kind,
                    business_description=description,business_address=address)
                db.session.add(item); db.session.commit()
                flash(f"Заявка BIZ-{item.id:04d} отправлена. После одобрения бизнес создастся автоматически.")
        return redirect(url_for("business_portal"))
    businesses=Business.query.filter_by(owner_id=u.id,active=True).order_by(Business.id.desc()).all()
    requests=Application.query.filter_by(user_id=u.id,application_type="business").order_by(Application.id.desc()).all()
    return page("""<div class="card"><h1>Бизнес</h1><p>Здесь отображаются ваши зарегистрированные бизнесы. После одобрения заявки система создаёт бизнес автоматически.</p>
{% for b in businesses %}<div class="tile"><h2>{{b.name}}</h2><p><b>ID:</b> {{b.code}} · <b>Тип:</b> {{b.business_type}}</p><p>{{b.description}}<br>{{b.address}}</p><p><a href="/taxes">Перейти к налогам</a></p></div>{% else %}<p>У вас пока нет зарегистрированного бизнеса.</p>{% endfor %}</div>
<div class="card"><h2>Подать заявку на открытие бизнеса</h2><form method="post"><input name="business_name" maxlength="160" placeholder="Название бизнеса" required><input name="business_type" maxlength="100" placeholder="Тип бизнеса (например, магазин)" required><input name="address" maxlength="250" placeholder="Адрес бизнеса" required><input name="description" maxlength="1000" placeholder="Краткое описание (необязательно)"><button>Отправить заявку</button></form></div>
<div class="card"><h2>Заявки на открытие бизнеса</h2>{% for x in requests %}<p><b>BIZ-{{'%04d'|format(x.id)}}</b> — {{x.business_name}} — <b>{{x.status}}</b>{% if x.review_reason %}<br><small>Комментарий: {{x.review_reason}}</small>{% endif %}{% if x.created_business_id %}<br><small>Создан бизнес ID: {{x.created_business_id}}</small>{% endif %}</p>{% else %}<p>Заявок пока нет.</p>{% endfor %}</div>""",businesses=businesses,requests=requests)

@app.route("/applications", methods=["GET","POST"])
@login_required
def applications():
    u=current_user()
    if request.method=="POST":
        title=request.form.get("title","").strip()
        if title:
            db.session.add(Application(user_id=u.id,title=title,application_type="general",status="На рассмотрении")); db.session.commit()
    items=Application.query.filter_by(user_id=u.id).order_by(Application.id.desc()).all()
    return page("""<div class="card"><h1>Мои заявления</h1><form method="post"><input name="title" placeholder="Название заявления" required><button>Подать заявление</button></form>{% for x in items %}<p>{{x.title}} — <b>{{x.status}}</b>{% if x.review_reason %}<br><small>Комментарий: {{x.review_reason}}</small>{% endif %}</p>{% else %}<p>Заявлений пока нет.</p>{% endfor %}</div>""",items=items)

@app.route("/admin/applications")
@admin_required
def admin_applications():
    items=Application.query.order_by(Application.id.desc()).all()
    return page("""<div class="card"><h1>Рассмотрение заявок</h1><p>Одобрение бизнес-заявки автоматически создаёт бизнес и связывает его с гражданином.</p>
{% for x in items %}<div class="tile"><h2>{{x.title}}</h2><p>Заявка #{{x.id}} · {{x.application_type}} · Гражданин: {{x.user.full_name or x.user.login}}</p>
{% if x.application_type=='business' %}<p>Название: {{x.business_name}}<br>Тип: {{x.business_type}}<br>Адрес: {{x.business_address}}<br>Описание: {{x.business_description}}</p>{% endif %}
<p><b>Статус: {{x.status}}</b></p>{% if x.review_reason %}<p>Комментарий: {{x.review_reason}}</p>{% endif %}
{% if x.status=='На рассмотрении' %}<form method="post" action="/admin/applications/{{x.id}}/approve"><button>Одобрить{% if x.application_type=='business' %} и создать бизнес{% endif %}</button></form><form method="post" action="/admin/applications/{{x.id}}/reject"><input name="reason" maxlength="500" placeholder="Причина отказа (обязательно)" required><button style="background:#a83232">Отклонить</button></form>{% elif x.created_business_id %}<p>Бизнес создан: ID {{x.created_business_id}}</p>{% endif %}</div>{% else %}<p>Заявок пока нет.</p>{% endfor %}</div>""",items=items)

@app.route("/admin/applications/<int:application_id>/approve", methods=["POST"])
@admin_required
def approve_application(application_id):
    item=db.session.get(Application,application_id)
    if not item: return "Заявка не найдена",404
    if item.status != "На рассмотрении":
        flash("Эта заявка уже обработана."); return redirect(url_for("admin_applications"))
    try:
        if item.application_type == "business":
            if item.created_business_id:
                flash("Бизнес по этой заявке уже существует."); return redirect(url_for("admin_applications"))
            business=Business(owner_id=item.user_id,name=item.business_name,
                business_type=item.business_type,description=item.business_description,
                address=item.business_address,code=f"RT-BIZ-{item.id:06d}")
            db.session.add(business)
            db.session.flush()
            item.created_business_id=business.id
        item.status="Одобрена"
        item.review_reason=""
        db.session.commit()
        flash("Заявка одобрена. Бизнес автоматически создан и привязан к гражданину." if item.application_type=="business" else "Заявка одобрена.")
    except Exception:
        db.session.rollback()
        app.logger.exception("Application approval failed")
        flash("Не удалось обработать заявку. Проверьте данные и повторите.")
    return redirect(url_for("admin_applications"))

@app.route("/admin/applications/<int:application_id>/reject", methods=["POST"])
@admin_required
def reject_application(application_id):
    item=db.session.get(Application,application_id)
    if not item: return "Заявка не найдена",404
    reason=request.form.get("reason", "").strip()
    if item.status != "На рассмотрении": flash("Эта заявка уже обработана.")
    elif not reason: flash("Укажите причину отказа.")
    else:
        item.status="Отклонена"; item.review_reason=reason[:500]; db.session.commit()
        flash("Заявка отклонена. Причина доступна гражданину в личном кабинете.")
    return redirect(url_for("admin_applications"))

@app.route("/taxes")
@login_required
def taxes():
    u=current_user()
    businesses=Business.query.filter_by(owner_id=u.id,active=True).all()
    if u.role != "admin" and not businesses:
        flash("Раздел «Налоги» доступен только гражданам с зарегистрированным бизнесом.")
        return redirect(url_for("business_portal"))
    entries=TaxEntry.query.filter_by(user_id=u.id).order_by(TaxEntry.id.desc()).all()
    balance=sum(x.amount for x in entries)
    return page("""<div class="card"><h1>Налоги</h1><p>Налоговый раздел доступен, так как у вас есть зарегистрированный бизнес.</p><h2>Баланс: {{balance}} ₸</h2><p>История платежей и начислений</p>{% for x in entries %}<p>{{x.description}} — {{x.amount}} ₸</p>{% else %}<p>Записей пока нет.</p>{% endfor %}</div>""",balance=balance,entries=entries)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

def migrate_business_applications():
    """Add the new application fields to databases created by the starter version."""
    inspector = inspect(db.engine)
    if "application" not in inspector.get_table_names():
        return
    existing = {column["name"] for column in inspector.get_columns("application")}
    additions = {
        "application_type": "VARCHAR(40) DEFAULT 'general'",
        "review_reason": "VARCHAR(500) DEFAULT ''",
        "business_name": "VARCHAR(160) DEFAULT ''",
        "business_type": "VARCHAR(100) DEFAULT ''",
        "business_description": "VARCHAR(1000) DEFAULT ''",
        "business_address": "VARCHAR(250) DEFAULT ''",
        "created_business_id": "INTEGER",
    }
    for column, sql_type in additions.items():
        if column not in existing:
            db.session.execute(text(f"ALTER TABLE application ADD COLUMN {column} {sql_type}"))
    db.session.commit()

def bootstrap():
    with app.app_context():
        db.create_all()
        migrate_business_applications()
        admin_login=os.getenv("ADMIN_LOGIN")
        admin_password=os.getenv("ADMIN_BOOTSTRAP_PASSWORD")
        if admin_login and admin_password and not User.query.filter_by(role="admin").first():
            db.session.add(User(login=admin_login,password_hash=generate_password_hash(admin_password),full_name="Главный администратор RT",role="admin"))
            db.session.commit()

# IMPORTANT: Gunicorn imports this module; initialize the database on import too.
# This ensures tables exist when Render starts the app with: gunicorn app:app
bootstrap()

if __name__ == "__main__":
    app.run(host="0.0.0.0",port=int(os.getenv("PORT","5000")),debug=False)
