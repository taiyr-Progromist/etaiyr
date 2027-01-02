import os, secrets, hashlib, hmac, struct, time, json, re, html
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, redirect, url_for, session, flash, render_template_string, Response, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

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
    value = db.Column(db.Text, default="")

class StaffPermission(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), unique=True, nullable=False)
    permissions_json = db.Column(db.Text, default="[]")
    user = db.relationship("User", foreign_keys=[user_id])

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
    owner = db.relationship("User", foreign_keys=[owner_id])
    name = db.Column(db.String(160), nullable=False)
    business_type = db.Column(db.String(100), default="")
    description = db.Column(db.String(1000), default="")
    address = db.Column(db.String(250), default="")
    active = db.Column(db.Boolean, default=True)
    tax_rate = db.Column(db.Float, default=5.0)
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
    status = db.Column(db.String(30), default="Действует")
    linked_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), unique=True, nullable=True)
    linked_user = db.relationship("User", foreign_keys=[linked_user_id])
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    target_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    actor = db.relationship("User", foreign_keys=[actor_id])
    target_user = db.relationship("User", foreign_keys=[target_user_id])
    action = db.Column(db.String(250), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)  # NULL means public announcement
    title = db.Column(db.String(160), nullable=False)
    message = db.Column(db.String(2000), nullable=False)
    kind = db.Column(db.String(30), default="Уведомление")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ConsultationOffer(db.Model):
    """Appointment opportunity created by an eTaiyr administrator."""
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(160), nullable=False)
    category = db.Column(db.String(60), default="Консультация")
    staff_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    staff = db.relationship("User", foreign_keys=[staff_user_id])
    starts_at = db.Column(db.DateTime, nullable=False)
    details = db.Column(db.String(1000), default="")
    active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    appointments = db.relationship("Appointment", back_populates="offer", cascade="all, delete-orphan")


class Appointment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    offer_id = db.Column(db.Integer, db.ForeignKey("consultation_offer.id"), nullable=False)
    offer = db.relationship("ConsultationOffer", foreign_keys=[offer_id], back_populates="appointments")
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    user = db.relationship("User", foreign_keys=[user_id])
    full_name = db.Column(db.String(160), nullable=False)
    reason = db.Column(db.String(1000), nullable=False)
    appointment_at = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(30), default="pending")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class LimonCodeUse(db.Model):
    """Records a verified code window to prevent reusing the same one-time code."""
    id = db.Column(db.Integer, primary_key=True)
    login = db.Column(db.String(80), nullable=False)
    counter = db.Column(db.Integer, nullable=False)
    used_at = db.Column(db.DateTime, default=datetime.utcnow)
    __table_args__ = (db.UniqueConstraint("login", "counter", name="uq_limon_code_login_counter"),)


def log_action(action, target_user_id=None):
    actor = current_user()
    db.session.add(AuditLog(actor_id=actor.id if actor else None,
                            target_user_id=target_user_id, action=action[:250]))


def notify_user(user_id, title, message, kind="Уведомление"):
    db.session.add(Notification(user_id=user_id, title=title[:160],
                                message=message[:2000], kind=kind[:30]))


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
        main_login=os.getenv("ADMIN_LOGIN", "")
        admins=User.query.filter_by(role="admin").order_by(User.id.asc()).all()
        is_main=(bool(main_login) and u.login==main_login) or (not main_login and admins and u.id==admins[0].id)
        if not is_main:
            permission_map={
                "admin":"citizens", "toggle_user":"citizens", "admin_edit_user":"citizens", "admin_reset_password":"citizens", "admin_delete_user":"citizens", "admin_user_history":"citizens",
                "admin_passports":"passports", "admin_edit_passport":"passports", "admin_passport_status":"passports", "admin_unlink_passport":"passports", "link_passport":"passports",
                "admin_businesses":"business", "admin_applications":"applications", "approve_application":"applications", "reject_application":"applications",
                "admin_notifications":"notifications", "admin_consultations":"consultations", "toggle_consultation":"consultations", "delete_consultation":"consultations"
            }
            required=permission_map.get(fn.__name__)
            try:
                row=StaffPermission.query.filter_by(user_id=u.id).first()
                granted=json.loads(row.permissions_json) if row else []
            except (ValueError, TypeError): granted=[]
            if not required or required not in granted:
                return page("<div class='card'><h1>Нет доступа</h1><p>У вашей учётной записи нет разрешения на этот раздел.</p></div>"), 403
        return fn(*args, **kwargs)
    return wrapper

PAGE = """
<!doctype html><html lang="{{ lang }}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ site_name }} — Электронное правительство</title>
<style>
*{box-sizing:border-box}
body{margin:0;font-family:Inter,Arial,sans-serif;background:{{ bg_color }};color:{{ text_color }};min-height:100vh}
header{background:linear-gradient(110deg,{{ header_color }},{{ button_color }});color:white;padding:20px max(5%,calc((100% - 1120px)/2));display:flex;justify-content:space-between;align-items:center;gap:18px;box-shadow:0 5px 22px #1233}
.brand{font-size:27px;font-weight:800;letter-spacing:.3px}.sub{font-size:12px;opacity:.88;margin-top:3px}
main{max-width:1120px;margin:32px auto;padding:0 20px}.card{background:white;border:1px solid #e4ebf5;border-radius:18px;padding:26px;margin:16px 0;box-shadow:0 8px 28px #17365d12}
h1{font-size:27px;line-height:1.25;margin:0 0 16px;color:#16365f}h2{font-size:19px;color:#0756a5;margin:0 0 10px}
input,select,button{width:100%;padding:13px 15px;margin:8px 0;border:1px solid #cbd7e6;border-radius:10px;font-size:15px;background:#fff}
input:focus,select:focus{outline:3px solid #0b75d522;border-color:#0872ca}
button{background:{{ button_color }};color:white;border:0;font-weight:700;cursor:pointer;box-shadow:0 4px 10px #0867bd25;transition:transform .15s,filter .15s}
button:hover,a:hover{filter:brightness(1.07);transform:translateY(-1px)}
a{display:inline-flex;align-items:center;justify-content:center;gap:7px;padding:10px 15px;margin:4px 5px 4px 0;border-radius:10px;background:{{ button_soft }};color:{{ button_text }};text-decoration:none;font-weight:700;font-size:14px;border:1px solid #d6e7fb;transition:transform .15s,filter .15s}
header a{background:#ffffff1c;color:white;border-color:#ffffff40}
nav{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}nav a{margin:0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px}.tile{padding:21px;background:linear-gradient(145deg,#f4f8ff,#eaf3ff);border:1px solid #dce9f8;border-radius:15px;min-height:125px;transition:transform .18s,box-shadow .18s}.tile:hover{transform:translateY(-3px);box-shadow:0 8px 20px #17365d15}.tile p{margin-bottom:0;line-height:1.55}
.notice{background:#fff7df;border:1px solid #f4df9e;padding:14px 16px;border-radius:12px;margin:12px 0}.msg{color:#9b2525}
small{color:#61738a}
.header-actions{display:flex;align-items:center;gap:6px;flex-wrap:wrap}.header-actions a{margin:0;padding:8px 10px}.snow-toggle{width:auto;margin:0;padding:8px 10px;font-size:12px}.garland{position:fixed;z-index:20;top:0;left:0;width:100%;text-align:center;letter-spacing:7px;font-size:22px;color:#e7c34b;text-shadow:0 0 8px #e7c34b;pointer-events:none;animation:twinkle 2s infinite alternate}.tree{position:fixed;z-index:1;bottom:10px;font-size:clamp(42px,7vw,90px);pointer-events:none;filter:drop-shadow(0 4px 5px #0002)}.tree-left{left:10px}.tree-right{right:10px}#snow-layer{position:fixed;inset:0;z-index:30;pointer-events:none;overflow:hidden}.flake{position:absolute;top:-20px;color:white;text-shadow:0 0 4px #9ab5d5;font-size:12px;animation:fall linear forwards}#snow-ground{position:fixed;z-index:29;bottom:0;left:0;width:100%;height:0;background:linear-gradient(#fff,#eaf4ff);border-radius:50% 50% 0 0;pointer-events:none;transition:height 1s}.snowman{position:fixed;z-index:31;bottom:var(--snow-height,45px);right:95px;font-size:54px;display:none;pointer-events:none}body.snowman-visible .snowman{display:block}@keyframes fall{to{transform:translateY(110vh) translateX(25px);opacity:.25}}@keyframes twinkle{from{opacity:.65}to{opacity:1;text-shadow:0 0 14px #fff}}@media(max-width:600px){header{padding:16px;display:flex;align-items:flex-start}.brand{font-size:24px}main{margin:16px auto;padding:0 12px}.card{padding:18px;border-radius:14px}h1{font-size:23px}.grid{grid-template-columns:1fr}nav{display:grid;grid-template-columns:1fr 1fr}nav a{margin:0;text-align:center;padding:12px 8px}a{font-size:13px}}
</style></head><body>
{% if decor_garland %}<div class="garland" aria-hidden="true">✦ ✧ ✦ ✧ ✦ ✧ ✦ ✧ ✦ ✧ ✦ ✧ ✦ ✧ ✦</div>{% endif %}
{% if decor_snow %}<div id="snow-layer" aria-hidden="true"></div><div id="snow-ground" aria-hidden="true"></div>{% endif %}
{% if decor_trees %}<div class="tree tree-left" aria-hidden="true">🎄</div><div class="tree tree-right" aria-hidden="true">🎄</div>{% endif %}
<header><div><div class="brand">{{ site_name }}</div><div class="sub">{{ site_subtitle }}</div></div>
<div class="header-actions"><a href="/language/ru">РУС</a><a href="/language/kk">ҚАЗ</a>{% if decor_snow and user and user.role == 'citizen' %}<button type="button" class="snow-toggle" onclick="toggleSnow()">Снег: вкл/выкл</button>{% endif %}{% if user %}<a style="color:white" href="/logout">Выйти</a>{% endif %}</div></header><main>
{% with messages=get_flashed_messages() %}{% for m in messages %}<div class="card msg">{{m}}</div>{% endfor %}{% endwith %}
""" + "{{ content|safe }}" + """
</main>
{% if decor_snow %}<div class="snowman" id="snowman" aria-hidden="true">⛄</div><script>
(function(){const layer=document.getElementById('snow-layer'),ground=document.getElementById('snow-ground');if(!layer||!ground)return;let height=0;const citizenSnow={{ 'true' if user and user.role == 'citizen' else 'false' }};const key='etaiyr_snow_enabled';let enabled=localStorage.getItem(key)!=='0';window.toggleSnow=function(){enabled=!enabled;localStorage.setItem(key,enabled?'1':'0');layer.style.display=enabled?'block':'none';ground.style.display=enabled?'block':'none';if(!enabled)document.body.classList.remove('snowman-visible');};function flake(){if(!enabled)return;const f=document.createElement('span');f.className='flake';f.textContent=Math.random()>.5?'❄':'✻';f.style.left=Math.random()*100+'vw';f.style.opacity=.45+Math.random()*.5;f.style.fontSize=(9+Math.random()*9)+'px';f.style.animationDuration=(7+Math.random()*6)+'s';layer.appendChild(f);setTimeout(()=>f.remove(),14000);}setInterval(flake,420);setInterval(()=>{if(!enabled)return;height=Math.min(95,height+1);ground.style.height=height+'px';document.documentElement.style.setProperty('--snow-height',(height+15)+'px');if(height>=55)document.body.classList.add('snowman-visible');},1800);if(!enabled){layer.style.display='none';ground.style.display='none';document.body.classList.remove('snowman-visible');}})();
</script>{% endif %}</body></html>
"""

def page(content, **ctx):
    u = current_user()
    lang = session.get("lang", "kk")
    site_name = get_setting("site_name", "eTaiyr")
    site_subtitle = get_setting("site_subtitle", "Электронное правительство Республики Тайыр")
    palette = {
        "header_color": get_setting("header_color", "#073b78"),
        "button_color": get_setting("button_color", "#0872ca"),
        "button_soft": get_setting("button_soft", "#e8f2ff"),
        "button_text": get_setting("button_text", "#0756a5"),
        "bg_color": get_setting("bg_color", "linear-gradient(135deg,#edf4ff 0%,#f7f9fd 55%,#eef3fb 100%)"),
        "text_color": get_setting("text_color", "#172b4d"),
    }
    rendered = render_template_string(content, **ctx)
    if lang == "kk":
        translations={
            "Выйти":"Шығу", "Вход в eTaiyr":"eTaiyr жүйесіне кіру", "Введите данные аккаунта.":"Аккаунт деректерін енгізіңіз.",
            "Логин":"Логин", "Пароль":"Құпиясөз", "Продолжить":"Жалғастыру", "Личный кабинет гражданина":"Азаматтың жеке кабинеті",
            "Добро пожаловать":"Қош келдіңіз", "Мои уведомления":"Менің хабарламаларым", "Цифровой паспорт":"Цифрлық паспорт",
            "Бизнес":"Бизнес", "Государственные услуги":"Мемлекеттік қызметтер", "Заявления":"Өтініштер", "Консультации":"Кеңестер",
            "Настройки":"Баптаулар", "Управление гражданами":"Азаматтарды басқару", "Список граждан":"Азаматтар тізімі",
            "Создать аккаунт":"Аккаунт құру", "Сохранить":"Сақтау", "Сохранить данные":"Деректерді сақтау",
            "Налоги":"Салықтар", "Записаться":"Жазылу", "Мои записи":"Менің жазбаларым", "Технические работы":"Техникалық жұмыстар",
            "Панель главного администратора RT":"RT бас әкімшісінің панелі", "Управление гражданами":"Азаматтарды басқару",
            "Добавить / выдать электронный паспорт":"Электрондық паспорт қосу / беру", "Уведомления":"Хабарландырулар",
            "Рассмотрение заявок":"Өтініштерді қарау", "Записи ко мне":"Маған жазылғандар", "Выйти":"Шығу",
            "Открыть мой паспорт":"Паспортты ашу", "Мои бизнесы и открытие бизнеса":"Менің бизнесім және бизнес ашу",
            "Мои заявления":"Менің өтініштерім", "Записаться и посмотреть мои записи":"Жазылу және жазбаларымды көру"
        }
        for old_text,new_text in translations.items():
            rendered=rendered.replace(old_text,new_text)
    # Text overrides are stored as JSON pairs and applied to visible page markup.
    try:
        overrides = json.loads(get_setting("text_overrides", "{}"))
        for old_text, new_text in overrides.items():
            if old_text:
                rendered = rendered.replace(old_text, html.escape(str(new_text)))
    except (ValueError, TypeError):
        pass
    return render_template_string(PAGE, content=rendered, user=u, lang=lang,
        site_name=site_name, site_subtitle=site_subtitle, decor_garland=get_setting("decor_garland", "1")=="1",
        decor_snow=get_setting("decor_snow", "1")=="1", decor_trees=get_setting("decor_trees", "1")=="1", **palette)

@app.route("/")
def home():
    u = current_user()
    return redirect(url_for("dashboard") if u else url_for("login"))

@app.route("/login", methods=["GET","POST"])
def login():
    if "lang" not in session: session["lang"] = get_setting("language_default", "kk")
    if request.method == "POST":
        login_name = request.form.get("login","").strip()
        password = request.form.get("password","")
        u = User.query.filter_by(login=login_name).first()
        if not u or not check_password_hash(u.password_hash, password) or u.blocked:
            flash("Неверный логин или пароль либо аккаунт заблокирован.")
        else:
            # Вход без одноразового кода: только логин и пароль.
            chosen_lang=session.get("lang", get_setting("language_default", "kk"))
            session.clear()
            session["lang"] = chosen_lang
            session["user_id"] = u.id
            return redirect(url_for("dashboard"))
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
    return redirect(url_for("dashboard"))

@app.route("/language/<lang>")
def change_language(lang):
    if lang in ("ru", "kk"):
        session["lang"] = lang
    return redirect(request.referrer or url_for("dashboard"))

@app.before_request
def maintenance_gate():
    if get_setting("maintenance", "0") != "1":
        return None
    endpoint=request.endpoint or ""
    allowed={"login","logout","static","change_language","admin_settings"}
    u=current_user()
    if endpoint in allowed:
        return None
    if u and u.role=="admin":
        admins=User.query.filter_by(role="admin").order_by(User.id.asc()).all()
        main_login=os.getenv("ADMIN_LOGIN", "")
        is_main=(bool(main_login) and u.login==main_login) or (not main_login and admins and u.id==admins[0].id)
        row=StaffPermission.query.filter_by(user_id=u.id).first()
        try: granted=json.loads(row.permissions_json) if row else []
        except (ValueError,TypeError): granted=[]
        if is_main or granted:
            return None
    msg=get_setting("maintenance_message", "Сайт временно недоступен. Проводятся технические работы.")
    return page("<div class='card' style='text-align:center;padding:50px 25px'><h1>🔧 Технические работы</h1><p>"+html.escape(msg)+"</p><p>Пожалуйста, зайдите позже.</p></div>"), 503

@app.before_request
def disabled_section_gate():
    u=current_user()
    if not u or u.role!="citizen": return None
    endpoint=request.endpoint or ""
    section_map={"citizen_passport":"passport","business_portal":"business","applications":"applications","taxes":"taxes","consultations":"consultations","citizen_notifications":"notifications"}
    section=section_map.get(endpoint)
    if section:
        try: enabled=json.loads(get_setting("enabled_sections", '["passport","business","medical","pension","court","police","taxes","applications","consultations","notifications"]'))
        except ValueError: enabled=[]
        if section not in enabled:
            return page("<div class='card'><h1>Раздел временно отключён</h1><p>Администратор временно приостановил работу этого сервиса. Ваши данные сохранены.</p></div>"), 503
    return None

@app.route("/dashboard")
@login_required
def dashboard():
    u=current_user()
    if u.must_change_password: return redirect(url_for("change_password"))
    if u.role=="admin":
        return page("""<div class="card"><h1>Панель главного администратора RT</h1><nav><a href="/admin">Управление гражданами</a><a href="/admin/passports">Добавить / выдать электронный паспорт</a><a href="/admin/businesses">Бизнесы</a><a href="/admin/notifications">Уведомления</a><a href="/admin/consultations">Консультации</a><a href="/consultations/mine">Записи ко мне</a>{% if is_main %}<a href="/admin/settings">Настройки</a>{% endif %}<a href="/codes">Коды Limon Bank</a></nav></div>
<div class="grid"><div class="tile"><h2>Граждане</h2><p>{{count}} аккаунтов</p></div><div class="tile"><h2>Консультации</h2><p><a href="/admin/consultations">Создать запись</a></p></div><div class="tile"><h2>Заявки</h2><p><a href="/admin/applications">Рассмотрение заявок</a> · {{pending}} ожидают</p></div><div class="tile"><h2>Бизнесы</h2><p>{{business_count}} зарегистрировано</p></div><div class="tile"><h2>Безопасность</h2><p>Настройки входа и подтверждения</p></div></div>""",count=User.query.filter_by(role="citizen").count(),pending=Application.query.filter_by(status="На рассмотрении").count(),business_count=Business.query.filter_by(active=True).count(), is_main=((bool(os.getenv("ADMIN_LOGIN")) and u.login==os.getenv("ADMIN_LOGIN")) or (not os.getenv("ADMIN_LOGIN") and u.id==User.query.filter_by(role="admin").order_by(User.id.asc()).first().id)))
    return page("""<div class="card"><h1>Личный кабинет гражданина</h1><p>Добро пожаловать, {{u.full_name or u.login}}!</p>{% for n in announcements %}<div class="notice"><b>{{n.title}}</b><p>{{n.message}}</p><small>{{n.created_at.strftime("%d.%m.%Y %H:%M")}}</small></div>{% endfor %}<p><a href="/notifications">Мои уведомления</a> · <a href="/consultations">Консультации и мои записи</a> · <a href="/consultations/mine">Записи ко мне</a> · <a href="/codes">Коды Limon Bank</a></p><div class="grid">
<div class="tile"><h2>Цифровой паспорт</h2><p><a href="/passport">Открыть мой паспорт</a></p></div><div class="tile"><h2>Бизнес</h2><p><a href="/business">Мои бизнесы и открытие бизнеса</a></p></div><div class="tile"><h2>Государственные услуги</h2><p>Доступные сервисы</p></div><div class="tile"><h2>Заявления</h2><p><a href="/applications">Мои заявления</a></p></div><div class="tile"><h2>Консультации</h2><p><a href="/consultations">Записаться и посмотреть мои записи</a></p></div>{% if businesses %}<div class="tile"><h2>Налоги</h2><p><a href="/taxes">Баланс и платежи</a></p></div>{% endif %}</div></div>""",u=u,businesses=Business.query.filter_by(owner_id=u.id,active=True).all(),announcements=Notification.query.filter_by(user_id=None).order_by(Notification.id.desc()).limit(5).all())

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
        admins=User.query.filter_by(role="admin").order_by(User.id.asc()).all()
        main_login=os.getenv("ADMIN_LOGIN", "")
        is_main=(bool(main_login) and current_user().login==main_login) or (not main_login and admins and current_user().id==admins[0].id)
        if not is_main:
            flash("Создавать аккаунты граждан может только главный администратор.")
            return redirect(url_for("admin"))
        if get_setting("registration_mode", "admin_only") == "disabled":
            flash("Создание новых аккаунтов временно отключено в настройках.")
            return redirect(url_for("admin"))
        login_name=request.form.get("login","").strip()
        password=request.form.get("password","")
        full_name=request.form.get("full_name","").strip()
        if not login_name or len(password)<10:
            flash("Укажите логин и пароль минимум из 10 символов.")
        elif User.query.filter_by(login=login_name).first():
            flash("Такой логин уже существует.")
        else:
            new_user=User(login=login_name,password_hash=generate_password_hash(password),full_name=full_name,role="citizen",must_change_password=True)
            db.session.add(new_user)
            db.session.flush()
            log_action(f"Создан аккаунт гражданина #{new_user.id}",new_user.id)
            db.session.commit()
            flash("Аккаунт гражданина создан. Передайте ему логин и временный пароль безопасным способом.")
    users=User.query.filter_by(role="citizen").order_by(User.id.desc()).all()
    return page("""<div class="card"><h1>Управление гражданами</h1><form method="post"><input name="full_name" placeholder="ФИО гражданина"><input name="login" placeholder="Новый логин" required><input name="password" type="password" placeholder="Временный пароль (10+ символов)" required><button>Создать аккаунт</button></form></div>
<div class="card"><h2>Список граждан</h2>{% for x in users %}<div class="tile"><b>{{x.full_name or x.login}}</b> — {{x.login}} — {% if x.blocked %}Заблокирован{% else %}Активен{% endif %}
<form method="post" action="/admin/users/{{x.id}}/edit"><input name="full_name" value="{{x.full_name}}" placeholder="ФИО"><input name="login" value="{{x.login}}" placeholder="Логин" required><button>Сохранить данные</button></form>
<form method="post" action="/admin/toggle/{{x.id}}"><button style="background:#52677f">{% if x.blocked %}Разблокировать{% else %}Заблокировать{% endif %}</button></form>
<form method="post" action="/admin/users/{{x.id}}/reset-password"><input name="password" type="password" minlength="10" placeholder="Новый временный пароль (10+ символов)" required><button>Сбросить пароль</button></form>
<p><a href="/admin/users/{{x.id}}/history">История действий</a></p>
<form method="post" action="/admin/users/{{x.id}}/delete" onsubmit="return confirm('Удалить аккаунт гражданина?')"><button style="background:#a83232">Удалить аккаунт</button></form></div>{% else %}<p>Граждан пока нет.</p>{% endfor %}</div>""",users=users)

@app.route("/admin/passports", methods=["GET", "POST"])
@admin_required
def admin_passports():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        birth_date = request.form.get("birth_date", "").strip()
        city = request.form.get("city", "").strip()
        address = request.form.get("address", "").strip()
        photo_url = request.form.get("photo_url", "").strip()
        user_id = request.form.get("user_id", type=int)
        citizen = db.session.get(User, user_id) if user_id else None
        if not full_name or not birth_date or not city:
            flash("Укажите ФИО, дату рождения и город.")
        elif user_id and (not citizen or citizen.role != "citizen"):
            flash("Выберите существующий аккаунт гражданина или оставьте паспорт без привязки.")
        elif citizen and CitizenPassport.query.filter_by(linked_user_id=citizen.id).first():
            flash("У выбранного аккаунта уже есть паспорт.")
        else:
            passport = CitizenPassport(
                passport_number="PENDING-" + secrets.token_hex(6).upper(),
                full_name=full_name,
                birth_date=birth_date,
                city=city,
                address=address,
                photo_url=photo_url[:500],
                linked_user_id=citizen.id if citizen else None,
            )
            db.session.add(passport)
            db.session.flush()
            log_action(f"Выдан паспорт {passport.passport_number}",citizen.id if citizen else None)
            passport.passport_number = f"RT-PAS-{passport.id:06d}"
            db.session.commit()
            if citizen:
                flash(f"Паспорт {passport.passport_number} выдан и привязан к аккаунту {citizen.login}.")
            else:
                flash(f"Паспорт {passport.passport_number} выдан без привязки к аккаунту. Его можно привязать позже.")
        return redirect(url_for("admin_passports"))

    passports = CitizenPassport.query.order_by(CitizenPassport.id.desc()).all()
    citizens = User.query.filter_by(role="citizen", blocked=False).order_by(User.full_name.asc()).all()
    citizens = [c for c in citizens if not CitizenPassport.query.filter_by(linked_user_id=c.id).first()]
    return page("""<div class="card"><h1>Электронные паспорта RT</h1>
<p>Можно выдать паспорт человеку, у которого ещё нет аккаунта eTaiyr.</p>
<form method="post"><input name="full_name" maxlength="160" placeholder="ФИО гражданина" required>
<label>Дата рождения</label><input type="date" name="birth_date" required>
<input name="city" maxlength="100" placeholder="Город" required>
<input name="address" maxlength="250" placeholder="Адрес проживания">
<input name="photo_url" maxlength="500" placeholder="Ссылка на фотографию (необязательно)">
<label>Аккаунт владельца паспорта</label>
<select name="user_id"><option value="">Пока без аккаунта — привязать позже</option>{% for c in citizens %}<option value="{{c.id}}">{{c.full_name or c.login}} — {{c.login}}</option>{% endfor %}</select>
<button>Сохранить и выдать паспорт</button></form></div>
<div class="card"><h2>Реестр паспортов</h2>
{% for p in passports %}<div class="tile"><h2>{{p.full_name}}</h2>
<p><b>Номер:</b> {{p.passport_number}}<br><b>Дата рождения:</b> {{p.birth_date}}<br><b>Город:</b> {{p.city}}<br><b>Адрес:</b> {{p.address or 'Не указан'}}</p>
{% if p.photo_url %}<p><a href="{{p.photo_url}}" target="_blank" rel="noopener">Открыть фотографию</a></p>{% endif %}
{% if p.linked_user %}<p>Привязан к аккаунту: {{p.linked_user.login}}</p><form method="post" action="/admin/passports/{{p.id}}/unlink"><button style="background:#52677f">Отвязать аккаунт</button></form>{% else %}<form method="post" action="/admin/passports/{{p.id}}/link"><select name="user_id" required><option value="">Выберите аккаунт для привязки</option>{% for c in citizens %}<option value="{{c.id}}">{{c.full_name or c.login}} — {{c.login}}</option>{% endfor %}</select><button>Привязать аккаунт</button></form><small>Если человек пока не зарегистрирован, оставьте паспорт без привязки.</small>{% endif %}
<form method="post" action="/admin/passports/{{p.id}}/edit"><input name="full_name" value="{{p.full_name}}" placeholder="ФИО" required><input type="date" name="birth_date" value="{{p.birth_date}}"><input name="city" value="{{p.city}}" placeholder="Город"><input name="address" value="{{p.address}}" placeholder="Адрес"><input name="photo_url" value="{{p.photo_url}}" placeholder="Ссылка на фото"><button>Сохранить данные паспорта</button></form>
<form method="post" action="/admin/passports/{{p.id}}/status"><select name="status"><option {% if p.status=='Действует' %}selected{% endif %}>Действует</option><option {% if p.status=='Приостановлен' %}selected{% endif %}>Приостановлен</option><option {% if p.status=='Аннулирован' %}selected{% endif %}>Аннулирован</option></select><button>Изменить статус</button></form></div>{% else %}<p>Паспорта пока не выданы.</p>{% endfor %}</div>""", passports=passports, citizens=citizens)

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
<p><b>Статус:</b> {{p.status}}</p>{% if p.status != "Действует" %}<div class="notice">Действие паспорта приостановлено или документ аннулирован. Обратитесь к администрации RT.</div>{% endif %}<p><b>Номер паспорта:</b> {{p.passport_number}}</p><p><b>ФИО:</b> {{p.full_name}}</p>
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
        log_action(f"Аккаунт гражданина #{u.id}: {'заблокирован' if u.blocked else 'разблокирован'}",u.id)
        db.session.commit()
    return redirect(url_for("admin"))

@app.route("/admin/settings", methods=["GET","POST"])
@admin_required
def admin_settings():
    # Settings are restricted to the bootstrap/main administrator.
    admins = User.query.filter_by(role="admin").order_by(User.id.asc()).all()
    main_login = os.getenv("ADMIN_LOGIN", "")
    is_main = (bool(main_login) and current_user().login == main_login) or (not main_login and admins and current_user().id == admins[0].id)
    if not is_main:
        return page("<div class='card'><h1>Доступ запрещён</h1><p>Настройки доступны только главному администратору.</p></div>"), 403
    if request.method == "POST":
        action = request.form.get("action", "general")
        if action == "general":
            for key, formkey, default in [
                ("site_name","site_name","eTaiyr"),("site_subtitle","site_subtitle","Электронное правительство Республики Тайыр"),
                ("header_color","header_color","#073b78"),("button_color","button_color","#0872ca"),
                ("button_soft","button_soft","#e8f2ff"),("button_text","button_text","#0756a5"),
                ("bg_color","bg_color","#f2f6fc"),("text_color","text_color","#172b4d")]:
                val=request.form.get(formkey, default).strip()
                if key.endswith("color") and not re.fullmatch(r"#[0-9a-fA-F]{6}", val):
                    val=default
                set_setting(key,val[:180])
            set_setting("decor_garland", "1" if request.form.get("decor_garland") else "0")
            set_setting("decor_snow", "1" if request.form.get("decor_snow") else "0")
            set_setting("decor_trees", "1" if request.form.get("decor_trees") else "0")
            set_setting("maintenance", "1" if request.form.get("maintenance") else "0")
            set_setting("maintenance_message", request.form.get("maintenance_message", "Сайт временно недоступен. Проводятся технические работы.")[:500])
            set_setting("registration_mode", request.form.get("registration_mode", "admin_only"))
            set_setting("language_default", request.form.get("language_default", "kk"))
            log_action("Изменены основные настройки, оформление и украшения сайта")
            db.session.commit(); flash("Настройки сайта сохранены.")
        elif action == "text":
            old=request.form.get("old_text", "").strip(); new=request.form.get("new_text", "").strip()
            try: mapping=json.loads(get_setting("text_overrides", "{}"))
            except ValueError: mapping={}
            if old and new:
                mapping[old]=new
                set_setting("text_overrides", json.dumps(mapping, ensure_ascii=False))
                log_action(f"Изменена надпись сайта: {old[:80]}")
                db.session.commit(); flash("Надпись сохранена. Она будет заменяться на страницах сайта.")
            else: flash("Заполните исходную надпись и новый текст.")
        elif action == "text_delete":
            try: mapping=json.loads(get_setting("text_overrides", "{}"))
            except ValueError: mapping={}
            mapping.pop(request.form.get("old_text", ""), None)
            set_setting("text_overrides", json.dumps(mapping, ensure_ascii=False))
            log_action("Удалено правило замены надписи сайта"); db.session.commit(); flash("Замена надписи удалена.")
        elif action == "advanced":
            set_setting("enabled_sections", json.dumps(request.form.getlist("enabled_sections")))
            for key in ["rt_rules","custom_services","fees_config","departments_config","document_templates","application_deadlines","limits_config"]:
                set_setting(key, request.form.get(key, "")[:12000])
            set_setting("confirm_actions", json.dumps(request.form.getlist("confirm_actions")))
            set_setting("backup_daily", "1" if request.form.get("backup_daily") else "0")
            log_action("Изменены разделы сайта, правила RT и дополнительные параметры")
            db.session.commit(); flash("Дополнительные настройки сохранены.")
        elif action == "registration":
            set_setting("registration_mode", request.form.get("registration_mode", "admin_only"))
            db.session.commit(); flash("Режим регистрации сохранён.")
    try: overrides=json.loads(get_setting("text_overrides", "{}"))
    except ValueError: overrides={}
    vals={k:get_setting(k,d) for k,d in {
        "site_name":"eTaiyr","site_subtitle":"Электронное правительство Республики Тайыр","header_color":"#073b78",
        "button_color":"#0872ca","button_soft":"#e8f2ff","button_text":"#0756a5","bg_color":"#f2f6fc","text_color":"#172b4d",
        "maintenance_message":"Сайт временно недоступен. Проводятся технические работы.","registration_mode":"admin_only","language_default":"kk"}.items()}
    return page("""<div class='card'><h1>Центр управления eTaiyr</h1><p>Настройки доступны только главному администратору.</p><nav><a href='#general'>Основные настройки</a><a href='#texts'>Надписи сайта</a><a href='#decor'>Украшения</a><a href='#registration'>Регистрация</a></nav></div>
<div class='card' id='general'><h2>Основные настройки и оформление</h2><form method='post'><input type='hidden' name='action' value='general'>
<label>Название сайта</label><input name='site_name' value='{{v.site_name}}'><label>Описание сайта</label><input name='site_subtitle' value='{{v.site_subtitle}}'>
<div class='grid'><div><label>Цвет шапки</label><input type='color' name='header_color' value='{{v.header_color}}'></div><div><label>Цвет основных кнопок</label><input type='color' name='button_color' value='{{v.button_color}}'></div><div><label>Цвет вторичных кнопок</label><input type='color' name='button_soft' value='{{v.button_soft}}'></div><div><label>Цвет текста кнопок</label><input type='color' name='button_text' value='{{v.button_text}}'></div><div><label>Цвет фона</label><input type='color' name='bg_color' value='{{v.bg_color}}'></div><div><label>Основной цвет текста</label><input type='color' name='text_color' value='{{v.text_color}}'></div></div>
<h2 id='decor'>Украшения сайта</h2><p><label><input style='width:auto' type='checkbox' name='decor_garland' {% if garland %}checked{% endif %}> Гирлянды</label></p><p><label><input style='width:auto' type='checkbox' name='decor_snow' {% if snow %}checked{% endif %}> Умеренный снегопад с накоплением снега</label></p><p><label><input style='width:auto' type='checkbox' name='decor_trees' {% if trees %}checked{% endif %}> Ёлки по краям сайта</label></p>
<h2>Технические работы</h2><p><label><input style='width:auto' type='checkbox' name='maintenance' {% if maintenance %}checked{% endif %}> Включить страницу технических работ</label></p><label>Сообщение для граждан</label><input name='maintenance_message' value='{{v.maintenance_message}}'>
<h2 id='registration'>Регистрация граждан</h2><select name='registration_mode'><option value='admin_only' {% if v.registration_mode=='admin_only' %}selected{% endif %}>Только главный администратор создаёт аккаунты</option><option value='disabled' {% if v.registration_mode=='disabled' %}selected{% endif %}>Временно отключить создание аккаунтов</option></select>
<label>Основной язык сайта</label><select name='language_default'><option value='kk' {% if v.language_default=='kk' %}selected{% endif %}>Казахский</option><option value='ru' {% if v.language_default=='ru' %}selected{% endif %}>Русский</option></select><button>Сохранить оформление и настройки</button></form></div>
<div class='card' id='texts'><h2>Редактор надписей сайта</h2><p>Впиши точную исходную надпись, которую видишь на сайте, и новый текст. Замена применяется на страницах сайта.</p><form method='post'><input type='hidden' name='action' value='text'><label>Существующая надпись</label><input name='old_text' placeholder='Например: Личный кабинет гражданина' required><label>Новая надпись</label><input name='new_text' placeholder='Например: Кабинет гражданина' required><button>Сохранить надпись</button></form>
<h3>Сохранённые изменения</h3>{% for old,new in overrides.items() %}<div class='tile'><b>{{old}}</b><p>→ {{new}}</p><form method='post'><input type='hidden' name='action' value='text_delete'><input type='hidden' name='old_text' value='{{old}}'><button style='background:#a83232'>Удалить замену</button></form></div>{% else %}<p>Пока нет изменённых надписей.</p>{% endfor %}</div>
<div class='card' id='advanced'><h2>Разделы сайта и правила Республики Тайыр</h2><form method='post'><input type='hidden' name='action' value='advanced'>
<h3>Включённые разделы</h3>{% for key,label in section_labels.items() %}<label><input style='width:auto' type='checkbox' name='enabled_sections' value='{{key}}' {% if key in enabled_sections %}checked{% endif %}> {{label}}</label><br>{% endfor %}
<h3>Правила RT по разделам</h3><textarea name='rt_rules' rows='4' placeholder='Общие правила и правила каждого раздела'>{{advanced.rt_rules}}</textarea>
<h3>Собственные государственные услуги</h3><textarea name='custom_services' rows='3' placeholder='Одна услуга на строку'>{{advanced.custom_services}}</textarea>
<h3>Государственные сборы, налоги и штрафы</h3><textarea name='fees_config' rows='3' placeholder='Название сбора — сумма в ₸ — условия'>{{advanced.fees_config}}</textarea>
<h3>Ведомства RT</h3><textarea name='departments_config' rows='3' placeholder='Одно ведомство на строку'>{{advanced.departments_config}}</textarea>
<h3>Шаблоны документов</h3><textarea name='document_templates' rows='3' placeholder='Название и текст шаблона'>{{advanced.document_templates}}</textarea>
<h3>Сроки рассмотрения заявок</h3><textarea name='application_deadlines' rows='3' placeholder='Тип заявки — количество дней'>{{advanced.application_deadlines}}</textarea>
<h3>Системные лимиты</h3><textarea name='limits_config' rows='2' placeholder='Например: максимальный размер загружаемого файла'>{{advanced.limits_config}}</textarea>
<h3>Подтверждение важных действий</h3>{% for key,label in confirm_labels.items() %}<label><input style='width:auto' type='checkbox' name='confirm_actions' value='{{key}}' {% if key in confirm_actions %}checked{% endif %}> {{label}}</label><br>{% endfor %}
<label><input style='width:auto' type='checkbox' name='backup_daily' {% if backup_daily %}checked{% endif %}> Ежедневно создавать резервную копию (требуется BACKUP_DIR и постоянный диск)</label><button>Сохранить дополнительные настройки</button></form></div>
<div class='card' id='staff'><h2>Управление доступом сотрудников</h2><p>Выбери гражданина, назначь его сотрудником и отметь разрешённые разделы.</p><form method='post' action='/admin/settings/staff'><select name='user_id' required>{% for c in citizens %}<option value='{{c.id}}'>{{c.full_name or c.login}} — {{c.login}}</option>{% endfor %}</select>{% for key,label in permission_labels.items() %}<label><input style='width:auto' type='checkbox' name='permissions' value='{{key}}'> {{label}}</label><br>{% endfor %}<button>Сохранить права</button></form>{% for staff in staff_rows %}<div class='tile'><b>{{staff.user.full_name or staff.user.login}}</b><p>{{staff.permissions_json}}</p></div>{% endfor %}</div>
<div class='card' id='notify'><h2>Настройки уведомлений</h2><form method='post' action='/admin/settings/notifications'><label><input style='width:auto' type='checkbox' name='all_enabled' {% if notifications_enabled %}checked{% endif %}> Включить все уведомления</label><br>{% for key,label in notification_labels.items() %}<label><input style='width:auto' type='checkbox' name='events' value='{{key}}' {% if key in enabled_events %}checked{% endif %}> {{label}}</label><br>{% endfor %}<button>Сохранить уведомления</button></form></div>
<div class='card' id='audit'><h2>Журнал действий администраторов</h2><p>Все действия с датой, временем и именем. Журнал доступен только для просмотра.</p>{% for log in audit_logs %}<div class='tile'><b>{{log.created_at.strftime('%d.%m.%Y %H:%M:%S')}}</b> — {{(log.actor.full_name or log.actor.login) if log.actor else 'Система'}}<p>{{log.action}}</p></div>{% else %}<p>Записей пока нет.</p>{% endfor %}</div>
<div class='card' id='backups'><h2>Резервные копии</h2><p>Ежедневная копия в JSON при обращении к сайту, если настроен постоянный каталог BACKUP_DIR. Хранение бессрочное.</p><a href='/admin/settings/backup'>Создать и скачать копию сейчас</a><p><small>На Render укажи BACKUP_DIR=/var/data/etaiyr_backups и подключи Persistent Disk, иначе файлы могут исчезнуть после перезапуска или нового деплоя.</small></p></div>""", v=vals, overrides=overrides, garland=get_setting("decor_garland","1")=="1", snow=get_setting("decor_snow","1")=="1", trees=get_setting("decor_trees","1")=="1", maintenance=get_setting("maintenance","0")=="1",
        citizens=User.query.filter(User.id != current_user().id).order_by(User.full_name).all(), staff_rows=StaffPermission.query.all(),
        permission_labels={"citizens":"Управление гражданами","passports":"Паспорта","consultations":"Консультации","business":"Бизнес","medical":"Медицина","pension":"Пенсионный фонд","court":"Суд","police":"Полиция","taxes":"Налоги","applications":"Просмотр заявок"},
        notification_labels={"new_applications":"Новые заявки","application_decisions":"Решения по заявкам","consultations":"Новые консультации","site_errors":"Ошибки сайта"},
        enabled_events=json.loads(get_setting("admin_notification_events", '["new_applications","application_decisions","consultations","site_errors"]')),
        notifications_enabled=get_setting("admin_notifications_enabled","1")=="1",
        section_labels={"passport":"Цифровой паспорт","business":"Бизнес","medical":"Медицина","pension":"Пенсионный фонд","court":"Суд","police":"Полиция","taxes":"Налоги","applications":"Заявления","consultations":"Консультации","notifications":"Уведомления"},
        enabled_sections=json.loads(get_setting("enabled_sections", '["passport","business","medical","pension","court","police","taxes","applications","consultations","notifications"]')),
        advanced={k:get_setting(k,"") for k in ["rt_rules","custom_services","fees_config","departments_config","document_templates","application_deadlines","limits_config"]},
        confirm_labels={"delete":"Удаление данных","restore":"Восстановление резервной копии","block":"Блокировка гражданина или сотрудника","settings":"Изменение важных настроек","fees":"Изменение сборов и штрафов"},
        confirm_actions=json.loads(get_setting("confirm_actions", '["delete","restore","block","settings","fees"]')),
        backup_daily=get_setting("backup_daily","1")=="1",
        audit_logs=AuditLog.query.order_by(AuditLog.id.desc()).limit(100).all())

@app.route("/admin/settings/staff", methods=["POST"])
@admin_required
def admin_settings_staff():
    u=current_user(); admins=User.query.filter_by(role="admin").order_by(User.id.asc()).all(); main_login=os.getenv("ADMIN_LOGIN","")
    is_main=(bool(main_login) and u.login==main_login) or (not main_login and admins and u.id==admins[0].id)
    if not is_main: abort(403)
    citizen=db.session.get(User, request.form.get("user_id", type=int))
    if not citizen or citizen.role not in ("citizen","admin"):
        flash("Аккаунт не найден."); return redirect(url_for("admin_settings"))
    permissions=sorted(set(request.form.getlist("permissions")))
    citizen.role="admin" if permissions else "citizen"
    row=StaffPermission.query.filter_by(user_id=citizen.id).first()
    if not row and permissions: row=StaffPermission(user_id=citizen.id); db.session.add(row)
    if row: row.permissions_json=json.dumps(permissions)
    log_action(f"Назначены права сотрудника для аккаунта #{citizen.id}")
    db.session.commit(); flash("Права сотрудника сохранены.")
    return redirect(url_for("admin_settings")+"#staff")

@app.route("/admin/settings/notifications", methods=["POST"])
@admin_required
def admin_settings_notifications():
    u=current_user(); admins=User.query.filter_by(role="admin").order_by(User.id.asc()).all(); main_login=os.getenv("ADMIN_LOGIN","")
    if not ((bool(main_login) and u.login==main_login) or (not main_login and admins and u.id==admins[0].id)): abort(403)
    set_setting("admin_notification_events", json.dumps(request.form.getlist("events")))
    set_setting("admin_notifications_enabled", "1" if request.form.get("all_enabled") else "0")
    log_action("Изменены настройки уведомлений администратора"); db.session.commit()
    flash("Настройки уведомлений сохранены."); return redirect(url_for("admin_settings")+"#notify")

@app.route("/admin/settings/backup")
@admin_required
def admin_settings_backup():
    u=current_user(); admins=User.query.filter_by(role="admin").order_by(User.id.asc()).all(); main_login=os.getenv("ADMIN_LOGIN","")
    if not ((bool(main_login) and u.login==main_login) or (not main_login and admins and u.id==admins[0].id)): abort(403)
    models=[User,Setting,Application,Business,TaxEntry,CitizenPassport,AuditLog,Notification,ConsultationOffer,Appointment,StaffPermission,LimonCodeUse]
    payload={"created_at":datetime.utcnow().isoformat()+"Z","format":"eTaiyr-json-backup-v1","tables":{}}
    for model in models:
        rows=[]
        for obj in model.query.all():
            rows.append({col.name:(getattr(obj,col.name).isoformat() if isinstance(getattr(obj,col.name),datetime) else getattr(obj,col.name)) for col in model.__table__.columns})
        payload["tables"][model.__tablename__]=rows
    data=json.dumps(payload,ensure_ascii=False,indent=2)
    log_action("Создана и скачана резервная копия базы данных"); db.session.commit()
    return Response(data,mimetype="application/json",headers={"Content-Disposition":"attachment; filename=etaiyr-backup-"+datetime.utcnow().strftime("%Y%m%d-%H%M%S")+".json"})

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
        if item.application_type == "business":
            notify_user(item.user_id, "Заявка одобрена", f"Ваша заявка на бизнес «{item.business_name}» одобрена. Бизнес создан.", "Решение заявления")
        else:
            notify_user(item.user_id, "Заявка одобрена", f"Ваше заявление «{item.title}» одобрено.", "Решение заявления")
        log_action(f"Одобрена заявка #{item.id}", item.user_id)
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
        item.status="Отклонена"; item.review_reason=reason[:500]
        notify_user(item.user_id, "Заявка отклонена", f"Заявление «{item.title}» отклонено. Причина: {reason[:450]}", "Решение заявления")
        log_action(f"Отклонена заявка #{item.id}", item.user_id)
        db.session.commit()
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

@app.route("/admin/users/<int:user_id>/edit", methods=["POST"])
@admin_required
def admin_edit_user(user_id):
    u=db.session.get(User,user_id)
    if not u or u.role!="citizen": return "Гражданин не найден",404
    new_login=request.form.get("login","").strip()[:80]
    if not new_login:
        flash("Логин не может быть пустым.")
    elif User.query.filter(User.login==new_login,User.id!=u.id).first():
        flash("Этот логин уже занят.")
    else:
        u.full_name=request.form.get("full_name","").strip()[:160]
        u.login=new_login
        log_action(f"Изменены данные гражданина #{u.id}",u.id)
        db.session.commit(); flash("Данные гражданина обновлены.")
    return redirect(url_for("admin"))

@app.route("/admin/users/<int:user_id>/reset-password", methods=["POST"])
@admin_required
def admin_reset_password(user_id):
    u=db.session.get(User,user_id); password=request.form.get("password","")
    if not u or u.role!="citizen": return "Гражданин не найден",404
    if len(password)<10: flash("Пароль должен содержать не менее 10 символов.")
    else:
        u.password_hash=generate_password_hash(password); u.must_change_password=True
        log_action(f"Сброшен пароль гражданина #{u.id}",u.id)
        db.session.commit(); flash("Пароль изменён. При следующем входе гражданин должен установить новый пароль.")
    return redirect(url_for("admin"))

@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    u=db.session.get(User,user_id)
    if not u or u.role!="citizen": return "Гражданин не найден",404
    # Keep business and application history intact; detach passport and remove account-linked notifications.
    CitizenPassport.query.filter_by(linked_user_id=u.id).update({"linked_user_id":None})
    Notification.query.filter_by(user_id=u.id).delete()
    AuditLog.query.filter_by(target_user_id=u.id).update({"target_user_id":None})
    AuditLog.query.filter_by(actor_id=u.id).update({"actor_id":None})
    Application.query.filter_by(user_id=u.id).delete()
    TaxEntry.query.filter_by(user_id=u.id).delete()
    Business.query.filter_by(owner_id=u.id).delete()
    db.session.delete(u); db.session.commit(); flash("Аккаунт удалён. Бизнесы деактивированы, паспорта отвязаны.")
    return redirect(url_for("admin"))

@app.route("/admin/users/<int:user_id>/history")
@admin_required
def admin_user_history(user_id):
    u=db.session.get(User,user_id)
    if not u: return "Гражданин не найден",404
    logs=AuditLog.query.filter_by(target_user_id=u.id).order_by(AuditLog.id.desc()).all()
    return page("""<div class="card"><h1>История гражданина</h1><p>{{u.full_name or u.login}} — {{u.login}}</p>{% for x in logs %}<p>{{x.created_at.strftime('%d.%m.%Y %H:%M')}} — {{x.action}}</p>{% else %}<p>Записей пока нет. Новые административные действия будут записываться.</p>{% endfor %}</div>""",u=u,logs=logs)

@app.route("/admin/passports/<int:passport_id>/edit", methods=["POST"])
@admin_required
def admin_edit_passport(passport_id):
    p=db.session.get(CitizenPassport,passport_id)
    if not p: return "Паспорт не найден",404
    p.full_name=request.form.get("full_name","").strip()[:160]
    p.birth_date=request.form.get("birth_date","")[:20]
    p.city=request.form.get("city","").strip()[:100]
    p.address=request.form.get("address","").strip()[:250]
    p.photo_url=request.form.get("photo_url","").strip()[:500]
    log_action(f"Изменены данные паспорта {p.passport_number}",p.linked_user_id)
    db.session.commit(); flash("Паспортные данные обновлены.")
    return redirect(url_for("admin_passports"))

@app.route("/admin/passports/<int:passport_id>/status", methods=["POST"])
@admin_required
def admin_passport_status(passport_id):
    p=db.session.get(CitizenPassport,passport_id)
    if not p: return "Паспорт не найден",404
    status=request.form.get("status","")
    if status not in ["Действует","Приостановлен","Аннулирован"]: flash("Неизвестный статус паспорта.")
    else:
        p.status=status; log_action(f"Статус паспорта {p.passport_number}: {status}",p.linked_user_id)
        if p.linked_user_id: notify_user(p.linked_user_id,"Изменён статус паспорта",f"Статус вашего паспорта: {status}.","Паспорт")
        db.session.commit(); flash("Статус паспорта обновлён.")
    return redirect(url_for("admin_passports"))

@app.route("/admin/passports/<int:passport_id>/unlink", methods=["POST"])
@admin_required
def admin_unlink_passport(passport_id):
    p=db.session.get(CitizenPassport,passport_id)
    if not p: return "Паспорт не найден",404
    old=p.linked_user_id; p.linked_user_id=None
    log_action(f"Паспорт {p.passport_number} отвязан от аккаунта",old)
    db.session.commit(); flash("Паспорт отвязан от аккаунта.")
    return redirect(url_for("admin_passports"))

@app.route("/admin/businesses", methods=["GET","POST"])
@admin_required
def admin_businesses():
    if request.method=="POST":
        b=db.session.get(Business,request.form.get("business_id",type=int))
        if not b: flash("Бизнес не найден.")
        else:
            action=request.form.get("action")
            if action=="tax":
                try: b.tax_rate=max(0,min(100,float(request.form.get("tax_rate","5"))))
                except ValueError: flash("Укажите корректную налоговую ставку.")
                else: log_action(f"Изменена ставка налога бизнеса {b.code}: {b.tax_rate}%",b.owner_id); db.session.commit(); flash("Налоговая ставка обновлена.")
            elif action=="toggle":
                b.active=not b.active; log_action(f"Бизнес {b.code}: {'активен' if b.active else 'заблокирован'}",b.owner_id); db.session.commit(); flash("Статус бизнеса изменён.")
        return redirect(url_for("admin_businesses"))
    items=Business.query.order_by(Business.id.desc()).all()
    return page("""<div class="card"><h1>Управление бизнесом</h1>{% for b in items %}<div class="tile"><h2>{{b.name}}</h2><p>{{b.code}} · Владелец: {{b.owner.login if b.owner else 'аккаунт удалён'}} · {% if b.active %}Активен{% else %}Заблокирован{% endif %}</p><form method="post"><input type="hidden" name="business_id" value="{{b.id}}"><input type="hidden" name="action" value="tax"><label>Налоговая ставка, %</label><input type="number" name="tax_rate" min="0" max="100" step="0.1" value="{{b.tax_rate}}"><button>Сохранить ставку</button></form><form method="post"><input type="hidden" name="business_id" value="{{b.id}}"><input type="hidden" name="action" value="toggle"><button style="background:#52677f">{% if b.active %}Заблокировать бизнес{% else %}Разблокировать бизнес{% endif %}</button></form></div>{% else %}<p>Бизнесов пока нет.</p>{% endfor %}</div>""",items=items)

@app.route("/admin/notifications", methods=["GET","POST"])
@admin_required
def admin_notifications():
    if request.method=="POST":
        title=request.form.get("title","").strip(); message=request.form.get("message","").strip()
        target=request.form.get("target","all")
        kind=request.form.get("kind","Общее уведомление")[:30]
        if not title or not message: flash("Заполните заголовок и текст уведомления.")
        elif target=="announcement":
            db.session.add(Notification(user_id=None,title=title,message=message,kind="Объявление")); log_action("Опубликовано объявление на главной странице")
            db.session.commit(); flash("Объявление опубликовано на главной странице граждан.")
        elif target=="all":
            for citizen in User.query.filter_by(role="citizen").all(): notify_user(citizen.id,title,message,kind)
            log_action("Отправлено уведомление всем гражданам"); db.session.commit(); flash("Уведомление отправлено всем гражданам.")
        else:
            citizen=db.session.get(User,request.form.get("user_id",type=int))
            if not citizen or citizen.role!="citizen": flash("Выберите гражданина.")
            else:
                notify_user(citizen.id,title,message,kind); log_action(f"Отправлено личное уведомление гражданину #{citizen.id}",citizen.id)
                db.session.commit(); flash("Уведомление отправлено гражданину.")
        return redirect(url_for("admin_notifications"))
    citizens=User.query.filter_by(role="citizen").order_by(User.full_name.asc()).all()
    return page("""<div class="card"><h1>Уведомления и объявления</h1><form method="post"><input name="title" maxlength="160" placeholder="Заголовок" required><input name="message" maxlength="2000" placeholder="Текст сообщения" required><label>Тип уведомления</label><select name="kind"><option>Общее уведомление</option><option>Новое правило</option><option>Решение заявления</option><option>Важное объявление</option></select><label>Кому отправить</label><select name="target"><option value="all">Всем гражданам</option><option value="announcement">Объявление на главной</option><option value="one">Одному гражданину</option></select><select name="user_id"><option value="">Выберите гражданина (для личного уведомления)</option>{% for c in citizens %}<option value="{{c.id}}">{{c.full_name or c.login}} — {{c.login}}</option>{% endfor %}</select><button>Отправить / опубликовать</button></form></div><div class="card"><h2>Последние объявления</h2>{% for n in announcements %}<p><b>{{n.title}}</b><br>{{n.message}}</p>{% else %}<p>Объявлений пока нет.</p>{% endfor %}</div>""",citizens=citizens,announcements=Notification.query.filter_by(user_id=None).order_by(Notification.id.desc()).limit(20).all())

@app.route("/notifications")
@login_required
def citizen_notifications():
    u=current_user(); items=Notification.query.filter_by(user_id=u.id).order_by(Notification.id.desc()).all()
    return page("""<div class="card"><h1>Мои уведомления</h1>{% for n in items %}<div class="tile"><small>{{n.kind}} · {{n.created_at.strftime('%d.%m.%Y %H:%M')}}</small><h2>{{n.title}}</h2><p>{{n.message}}</p></div>{% else %}<p>Уведомлений пока нет.</p>{% endfor %}</div>""",items=items)


# -----------------------------------------------------------------------------
# Consultations and appointments
# -----------------------------------------------------------------------------
def appointment_label(item):
    return {
        "pending": ("Ещё не прошла", "#d99a00"),
        "completed": ("Запись успешно прошла", "#16834a"),
        "no_show": ("Гражданин не пришёл", "#c62828"),
        "cancelled": ("Запись отменена", "#c62828"),
    }.get(item.status, ("Статус неизвестен", "#52677f"))


@app.route("/admin/consultations", methods=["GET", "POST"])
@admin_required
def admin_consultations():
    if request.method == "POST":
        title = request.form.get("title", "").strip()[:160]
        category = request.form.get("category", "Консультация").strip()[:60]
        staff = db.session.get(User, request.form.get("staff_user_id", type=int))
        details = request.form.get("details", "").strip()[:1000]
        if not title or not staff:
            flash("Укажите название и выберите сотрудника.")
        else:
            # starts_at is retained for compatibility with older database versions;
            # the actual date and time are selected by the citizen when booking.
            offer = ConsultationOffer(title=title, category=category, staff_user_id=staff.id,
                                      starts_at=datetime.max, details=details, active=True)
            db.session.add(offer)
            log_action(f"Создана консультация: {title}; сотрудник {staff.login}")
            db.session.commit()
            flash("Консультация успешно создана и опубликована.")
        return redirect(url_for("admin_consultations"))
    staff_users = User.query.filter(User.blocked.is_(False)).order_by(User.full_name.asc()).all()
    offers = ConsultationOffer.query.order_by(ConsultationOffer.created_at.desc()).all()
    return page("""<div class="card"><h1>Управление консультациями и записями</h1>
<p>Создавайте виды консультаций. Дату и время гражданин выберет при записи.</p>
<form method="post"><label>Название записи</label><input name="title" maxlength="160" placeholder="Например: Приём в ЦОН №1" required>
<label>Раздел</label><select name="category"><option>Запись в больницу</option><option>Запись в ЦОН</option><option>Консультация</option><option>Другое</option></select>
<label>К кому записаться</label><select name="staff_user_id" required><option value="">Выберите аккаунт сотрудника</option>{% for u in staff_users %}<option value="{{u.id}}">{{u.full_name or u.login}} — {{u.login}}{% if u.role=='admin' %} (администратор){% endif %}</option>{% endfor %}</select>
<label>Адрес или дополнительная информация</label><input name="details" maxlength="1000" placeholder="Адрес, кабинет, примечание">
<button>Создать консультацию</button></form></div>
<div class="card"><h2>Созданные консультации</h2>{% for o in offers %}<div class="tile"><b>{{o.title}}</b> · {{o.category}}
<p>К кому: {{o.staff.full_name or o.staff.login}}{% if not o.active %} · Неактивна{% endif %}</p><p>{{o.details}}</p><p>Записей: {{counts.get(o.id,0)}}</p>
<form method="post" action="/admin/consultations/{{o.id}}/toggle" style="display:inline"><button type="submit" style="background:#52677f">{% if o.active %}Скрыть{% else %}Опубликовать{% endif %}</button></form>
<form method="post" action="/admin/consultations/{{o.id}}/delete" style="display:inline" onsubmit="return confirm('Удалить консультацию и все связанные записи?')"><button type="submit" style="background:#c62828">Удалить консультацию</button></form></div>{% else %}<p>Консультаций пока нет.</p>{% endfor %}</div>""", staff_users=staff_users, offers=offers, counts={o.id:Appointment.query.filter_by(offer_id=o.id).count() for o in offers})


@app.route("/admin/consultations/<int:offer_id>/toggle", methods=["POST"])
@admin_required
def toggle_consultation(offer_id):
    offer = db.session.get(ConsultationOffer, offer_id)
    if not offer:
        return "Запись не найдена", 404
    offer.active = not offer.active
    log_action(f"Публикация записи {offer.title}: {'активна' if offer.active else 'скрыта'}", offer.staff_user_id)
    db.session.commit()
    flash("Статус записи изменён.")
    return redirect(url_for("admin_consultations"))


@app.route("/admin/consultations/<int:offer_id>/delete", methods=["POST"])
@admin_required
def delete_consultation(offer_id):
    offer = db.session.get(ConsultationOffer, offer_id)
    if not offer:
        flash("Консультация не найдена.")
        return redirect(url_for("admin_consultations"))
    title = offer.title
    # Appointment rows are removed through the relationship cascade.
    db.session.delete(offer)
    log_action(f"Удалена консультация: {title}")
    db.session.commit()
    flash("Консультация и связанные с ней записи удалены.")
    return redirect(url_for("admin_consultations"))


@app.route("/consultations")
@login_required
def consultations():
    u = current_user()
    offers = ConsultationOffer.query.filter_by(active=True).order_by(ConsultationOffer.created_at.desc()).all()
    appointments = Appointment.query.filter_by(user_id=u.id).order_by(Appointment.created_at.desc()).all()
    return page("""<div class="card"><h1>Консультации и запись</h1><p>Выберите подходящую запись, чтобы записаться.</p>
{% for o in offers %}<div class="tile"><h2>{{o.title}}</h2><p>{{o.category}}</p><p>К кому: {{o.staff.full_name or o.staff.login}}</p>{% if o.details %}<p>{{o.details}}</p>{% endif %}
{% if o.id in booked %}<p><b>Вы уже записаны на эту консультацию.</b></p>{% else %}<form method="post" action="/consultations/{{o.id}}/book"><input name="full_name" maxlength="160" placeholder="Ваше ФИО" value="{{u.full_name}}" required><label>Дата и время записи</label><input type="datetime-local" name="appointment_at" required min="{{min_datetime}}"><input name="reason" maxlength="1000" placeholder="Причина записи" required><button>Записаться</button></form>{% endif %}</div>{% else %}<p>Записей нету.</p>{% endfor %}</div>
<div class="card"><h2>Мои записи</h2>{% for a in appointments %}{% set label, color = labels[a.id] %}<div class="tile"><b>{{a.offer.title}}</b><p>{{(a.appointment_at or a.offer.starts_at).strftime('%d.%m.%Y в %H:%M')}} · {{a.offer.staff.full_name or a.offer.staff.login}}</p><p>ФИО: {{a.full_name}}</p><p>Причина: {{a.reason}}</p><p style="color:{{color}};font-weight:bold">● {{label}}</p>{% if a.status=='pending' and (a.appointment_at or a.offer.starts_at) > now %}{% if ((a.appointment_at or a.offer.starts_at)-now).total_seconds() >= 10800 %}<form method="post" action="/appointments/{{a.id}}/cancel"><button style="background:#52677f">Отменить запись</button></form>{% else %}<small>Отмена недоступна: до записи осталось меньше 3 часов.</small>{% endif %}{% endif %}</div>{% else %}<p>Вы пока никуда не записаны.</p>{% endfor %}</div>""", u=u, offers=offers, appointments=appointments, booked={a.offer_id for a in appointments if a.status != "cancelled"}, labels={a.id:appointment_label(a) for a in appointments}, now=datetime.now(), min_datetime=datetime.now().strftime("%Y-%m-%dT%H:%M"))


@app.route("/consultations/<int:offer_id>/book", methods=["POST"])
@login_required
def book_consultation(offer_id):
    u = current_user()
    offer = db.session.get(ConsultationOffer, offer_id)
    if not offer or not offer.active:
        flash("Эта запись больше недоступна.")
        return redirect(url_for("consultations"))
    full_name = request.form.get("full_name", "").strip()[:160]
    reason = request.form.get("reason", "").strip()[:1000]
    raw_appointment_at = request.form.get("appointment_at", "").strip()
    try:
        appointment_at = datetime.fromisoformat(raw_appointment_at)
    except (TypeError, ValueError):
        appointment_at = None
    if not full_name or not reason or not appointment_at:
        flash("Укажите ФИО, дату, время и причину записи.")
        return redirect(url_for("consultations"))
    if appointment_at <= datetime.now():
        flash("Выберите дату и время в будущем.")
        return redirect(url_for("consultations"))
    a = Appointment(offer_id=offer.id, user_id=u.id, full_name=full_name, reason=reason, appointment_at=appointment_at)
    db.session.add(a)
    notify_user(offer.staff_user_id, "Новая запись к вам", f"{full_name} записался(ась) на «{offer.title}» {appointment_at.strftime('%d.%m.%Y в %H:%M')}.", "Запись")
    log_action(f"Запись на консультацию: {offer.title}", u.id)
    db.session.commit()
    flash("Вы успешно записаны!")
    return redirect(url_for("consultations"))


@app.route("/consultations/mine")
@login_required
def appointments_to_me():
    u = current_user()
    offers = ConsultationOffer.query.filter_by(staff_user_id=u.id).all()
    ids = [o.id for o in offers]
    appointments = Appointment.query.filter(Appointment.offer_id.in_(ids)).order_by(Appointment.created_at.desc()).all() if ids else []
    return page("""<div class="card"><h1>Записи ко мне</h1><p>Здесь отображаются граждане, записавшиеся на ваши консультации.</p>{% for a in appointments %}{% set label, color = labels[a.id] %}<div class="tile"><h2>{{a.offer.title}}</h2><p>Дата: {{(a.appointment_at or a.offer.starts_at).strftime('%d.%m.%Y в %H:%M')}}</p><p>ФИО: {{a.full_name}}</p><p>Аккаунт: {{a.user.login}}</p><p>Причина: {{a.reason}}</p><p style="color:{{color}};font-weight:bold">● {{label}}</p>{% if a.status=='pending' %}<form method="post" action="/appointments/{{a.id}}/status"><button name="status" value="completed">Гражданин пришёл</button><button style="background:#c62828" name="status" value="no_show">Гражданин не пришёл</button><button style="background:#52677f" name="status" value="cancelled">Отменить запись</button></form>{% endif %}</div>{% else %}<p>Новых записей нет.</p>{% endfor %}</div>""", appointments=appointments, labels={a.id:appointment_label(a) for a in appointments})


@app.route("/appointments/<int:appointment_id>/cancel", methods=["POST"])
@login_required
def cancel_appointment(appointment_id):
    u = current_user()
    a = db.session.get(Appointment, appointment_id)
    if not a or a.user_id != u.id:
        return "Запись не найдена", 404
    if a.status != "pending":
        flash("Эту запись уже нельзя отменить.")
    elif ((a.appointment_at or a.offer.starts_at) - datetime.now()).total_seconds() < 10800:
        flash("Отменить запись можно не позднее чем за 3 часа до начала.")
    else:
        a.status = "cancelled"
        notify_user(a.offer.staff_user_id, "Запись отменена", f"{a.full_name} отменил(а) запись «{a.offer.title}».", "Запись")
        db.session.commit()
        flash("Запись отменена.")
    return redirect(url_for("consultations"))


@app.route("/appointments/<int:appointment_id>/status", methods=["POST"])
@login_required
def update_appointment_status(appointment_id):
    u = current_user()
    a = db.session.get(Appointment, appointment_id)
    if not a or (a.offer.staff_user_id != u.id and u.role != "admin"):
        return "Запись не найдена", 404
    if a.status != "pending":
        flash("Статус этой записи уже установлен.")
        return redirect(url_for("appointments_to_me"))
    status = request.form.get("status")
    if status not in ["completed", "no_show", "cancelled"]:
        flash("Неизвестный статус.")
    else:
        a.status = status
        text_status = {"completed": "Запись успешно прошла", "no_show": "Гражданин не пришёл", "cancelled": "Запись отменена"}[status]
        notify_user(a.user_id, "Изменён статус записи", f"{a.offer.title}: {text_status}.", "Запись")
        log_action(f"Статус записи #{a.id}: {text_status}", a.user_id)
        db.session.commit()
        flash("Статус записи обновлён.")
    return redirect(url_for("appointments_to_me"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# -----------------------------------------------------------------------------
# Limon Bank integration
# Configure both secrets in Render Environment Variables:
#   LIMON_BANK_API_KEY       - long random key shared with the bank backend
#   LIMON_BANK_TOTP_SECRET   - separate random secret used to generate 6-digit codes
# Never put either value in GitHub or in browser JavaScript.
# -----------------------------------------------------------------------------

def _limon_code(login_name, counter):
    """Generate a six-digit, 60-second code for one eTaiyr login."""
    secret = os.getenv("LIMON_BANK_TOTP_SECRET", "").encode("utf-8")
    if len(secret) < 32:
        raise RuntimeError("LIMON_BANK_TOTP_SECRET must contain at least 32 characters")
    message = (login_name.lower() + ":" + str(counter)).encode("utf-8")
    digest = hmac.new(secret, message, hashlib.sha256).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff
    return f"{number % 1000000:06d}"


def _limon_api_authorized():
    configured = os.getenv("LIMON_BANK_API_KEY", "")
    supplied = request.headers.get("Authorization", "")
    if not configured or len(configured) < 32 or not supplied.startswith("Bearer "):
        return False
    return hmac.compare_digest(supplied[7:], configured)


@app.route("/codes")
@login_required
def limon_codes_page():
    u = current_user()
    if not u or u.role != "citizen":
        return page('<div class="card"><h1>Коды Limon Bank</h1><p>Раздел предназначен для аккаунтов граждан.</p></div>')
    if u.blocked:
        return "Аккаунт заблокирован", 403
    if len(os.getenv("LIMON_BANK_TOTP_SECRET", "")) < 32:
        return page('<div class="card"><h1>Коды Limon Bank</h1><p>Раздел временно не настроен. Обратитесь к сотруднику eTaiyr.</p></div>')
    return page("""<div class="card"><h1>Коды Limon Bank</h1>
<p>Используйте этот одноразовый код для подтверждения входа в Limon Bank.</p>
<div style="font-size:38px;font-weight:bold;letter-spacing:8px;text-align:center;padding:18px" id="bank-code">------</div>
<p style="text-align:center">Обновление через <b id="countdown">60</b> сек.</p>
<p><small>Не сообщайте код другим людям. Сотрудники Банка не должны просить вас назвать пароль от eTaiyr.</small></p>
</div>
<script>
(async function(){
 const codeEl=document.getElementById('bank-code');
 const timerEl=document.getElementById('countdown');
 async function refresh(){
   try {
     const r=await fetch('/codes/current',{cache:'no-store',credentials:'same-origin'});
     if(!r.ok) throw new Error('Не удалось получить код');
     const d=await r.json(); codeEl.textContent=d.code;
   } catch(e) { codeEl.textContent='------'; }
 }
 function tick(){
   const left=60-Math.floor(Date.now()/1000)%60;
   timerEl.textContent=left;
   if(left===60 || codeEl.textContent==='------') refresh();
 }
 await refresh(); tick(); setInterval(tick,1000);
})();
</script>""")


@app.route("/codes/current")
@login_required
def limon_current_code():
    u = current_user()
    if not u or u.role != "citizen" or u.blocked:
        return {"error": "forbidden"}, 403
    try:
        counter = int(time.time() // 60)
        code = _limon_code(u.login, counter)
    except RuntimeError:
        return {"error": "not_configured"}, 503
    response = app.response_class(
        response=__import__("json").dumps({"code": code, "expires_in": 60 - int(time.time()) % 60}),
        status=200, mimetype="application/json"
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


@app.route("/api/limon-bank/verify", methods=["POST"])
def limon_bank_verify_code():
    """Server-to-server verification endpoint for the Limon Bank backend."""
    if not _limon_api_authorized():
        return {"valid": False, "error": "unauthorized"}, 401
    if not request.is_json:
        return {"valid": False, "error": "json_required"}, 400
    data = request.get_json(silent=True) or {}
    login_name = str(data.get("login", "")).strip()
    supplied_code = str(data.get("code", "")).strip()
    if not login_name or len(login_name) > 80 or len(supplied_code) != 6 or not supplied_code.isdigit():
        return {"valid": False, "error": "invalid_request"}, 400
    citizen = User.query.filter_by(login=login_name, role="citizen", blocked=False).first()
    if not citizen:
        return {"valid": False}, 200
    try:
        current_counter = int(time.time() // 60)
        # Allow adjacent 60-second windows for small clock/network delays.
        matched_counter = None
        for shift in (-1, 0, 1):
            candidate_counter = current_counter + shift
            if hmac.compare_digest(_limon_code(citizen.login, candidate_counter), supplied_code):
                matched_counter = candidate_counter
                break
    except RuntimeError:
        return {"valid": False, "error": "not_configured"}, 503
    if matched_counter is None:
        return {"valid": False}, 200
    # A code window can be accepted only once, even if the bank retries the request.
    db.session.add(LimonCodeUse(login=citizen.login, counter=matched_counter))
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return {"valid": False, "error": "code_already_used"}, 200
    return {
        "valid": True,
        "citizen": {"login": citizen.login, "full_name": citizen.full_name or citizen.login}
    }, 200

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
    if db.engine.dialect.name == "postgresql" and "setting" in inspect(db.engine).get_table_names():
        db.session.execute(text("ALTER TABLE setting ALTER COLUMN value TYPE TEXT"))
        db.session.commit()
    # Safe additive migrations for existing installations.
    for table, column, sql_type in [
        ("business", "tax_rate", "FLOAT DEFAULT 5.0"),
        ("citizen_passport", "status", "VARCHAR(30) DEFAULT 'Действует'"),
        ("appointment", "appointment_at", "DATETIME"),
    ]:
        if table in inspect(db.engine).get_table_names():
            cols={c["name"] for c in inspect(db.engine).get_columns(table)}
            if column not in cols:
                db.session.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {sql_type}"))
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


@app.before_request
def daily_backup_if_configured():
    """Create a daily JSON snapshot when a persistent BACKUP_DIR is configured."""
    backup_dir=os.getenv("BACKUP_DIR", "")
    if get_setting("backup_daily", "1") != "1" or not backup_dir or request.endpoint in ("static", "admin_settings_backup"):
        return None
    try:
        os.makedirs(backup_dir, exist_ok=True)
        day=datetime.utcnow().strftime("%Y-%m-%d")
        target=os.path.join(backup_dir, f"etaiyr-{day}.json")
        if os.path.exists(target): return None
        models=[User,Setting,Application,Business,TaxEntry,CitizenPassport,AuditLog,Notification,ConsultationOffer,Appointment,StaffPermission,LimonCodeUse]
        payload={"created_at":datetime.utcnow().isoformat()+"Z","format":"eTaiyr-json-backup-v1","tables":{}}
        for model in models:
            payload["tables"][model.__tablename__]=[{col.name:(getattr(obj,col.name).isoformat() if isinstance(getattr(obj,col.name),datetime) else getattr(obj,col.name)) for col in model.__table__.columns} for obj in model.query.all()]
        with open(target,"w",encoding="utf-8") as f: json.dump(payload,f,ensure_ascii=False)
    except Exception as exc:
        app.logger.error("Daily eTaiyr backup failed: %s", exc)
    return None


if __name__ == "__main__":
    app.run(host="0.0.0.0",port=int(os.getenv("PORT","5000")),debug=False)

if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql+psycopg://", 1)
elif db_url.startswith("postgresql://"):
    db_url = db_url.replace("postgresql://", "postgresql+psycopg://", 1)
