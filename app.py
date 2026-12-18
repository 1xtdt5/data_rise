# -*- coding: utf-8 -*-
"""
数据安全分级分类系统 - 云端部署版（SQLite）
基于 Flask + SQLite（单文件数据库，适合免费云平台部署）
"""
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime
from functools import wraps

from flask import Flask, g, render_template, request, redirect, url_for, abort, flash, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "risk-survey-cloud-secret-2026")

# ---------------- 数据库（SQLite 单文件） ----------------
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data.db")

ADMIN_USER = "admin"
ADMIN_PASS = "admin123"


def get_conn():
    if "conn" not in g:
        g.conn = sqlite3.connect(DB_PATH)
        g.conn.row_factory = sqlite3.Row
        g.conn.execute("PRAGMA foreign_keys = ON")
    return g.conn


@app.teardown_appcontext
def close_conn(exc):
    conn = g.pop("conn", None)
    if conn is not None:
        if exc is not None:
            conn.rollback()
        else:
            conn.commit()
        conn.close()


# ---------------- 初始化 ----------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE IF NOT EXISTS questions (
            id TEXT PRIMARY KEY,
            industry TEXT NOT NULL,
            type TEXT NOT NULL,
            title TEXT NOT NULL,
            options TEXT NOT NULL,
            required INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS surveys (
            token TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            industry TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS survey_questions (
            survey_token TEXT NOT NULL,
            question_id TEXT NOT NULL,
            sort_order INTEGER NOT NULL,
            PRIMARY KEY (survey_token, question_id)
        );
        CREATE TABLE IF NOT EXISTS answers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            survey_token TEXT NOT NULL,
            question_id TEXT NOT NULL,
            answer TEXT NOT NULL,
            remark TEXT,
            respondent_name TEXT,
            respondent_phone TEXT,
            answered_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            display_name TEXT,
            created_at TEXT NOT NULL
        );
    """)
    # 老库兼容补列
    cols = [r[1] for r in cur.execute("PRAGMA table_info(answers)").fetchall()]
    for col in ["remark", "respondent_name", "respondent_phone"]:
        if col not in cols:
            cur.execute(f"ALTER TABLE answers ADD COLUMN {col} TEXT")
    conn.commit()

    # 首次为空时从 questions_backup.json 导入题库
    cur.execute("SELECT COUNT(*) FROM questions")
    if cur.fetchone()[0] == 0:
        bak = os.path.join(os.path.dirname(os.path.abspath(__file__)), "questions_backup.json")
        if os.path.exists(bak):
            with open(bak, encoding="utf-8") as f:
                qs = json.load(f)
            for q in qs:
                cur.execute(
                    "INSERT INTO questions (id, industry, type, title, options, required) "
                    "VALUES (?,?,?,?,?,?)",
                    (q["id"], q["industry"], q["type"], q["title"],
                     json.dumps(q["options"], ensure_ascii=False), q.get("required", 1)),
                )
            conn.commit()
            print(f"[init_db] 已导入题库 {len(qs)} 道")
    conn.close()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated


@app.template_filter("strip_prefix")
def strip_prefix(text):
    return re.sub(r"^\[.+?｜.+?\]\s*", "", text or "")


# ---------------- 工具 ----------------
def fetch_questions(industry=None, qtype=None):
    sql = "SELECT id, industry, type, title, options, required FROM questions WHERE 1=1"
    args = []
    if industry:
        sql += " AND industry=?"
        args.append(industry)
    if qtype:
        sql += " AND type=?"
        args.append(qtype)
    sql += " ORDER BY industry, id"
    conn = get_conn()
    cur = conn.execute(sql, args)
    rows = [dict(r) for r in cur.fetchall()]
    for r in rows:
        if isinstance(r["options"], str):
            r["options"] = json.loads(r["options"])
    return rows


def industry_list():
    conn = get_conn()
    cur = conn.execute("SELECT DISTINCT industry FROM questions ORDER BY industry")
    return [r[0] for r in cur.fetchall()]


# ---------------- 登录注册 ----------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "").strip()
        conn = get_conn()
        cur = conn.execute("SELECT username, password_hash, display_name FROM users WHERE username=?", (u,))
        user = cur.fetchone()
        if user and check_password_hash(user["password_hash"], p):
            session["logged_in"] = True
            session["username"] = user["display_name"] or user["username"]
            return redirect(request.args.get("next") or url_for("home"))
        if u == ADMIN_USER and p == ADMIN_PASS:
            session["logged_in"] = True
            session["username"] = u
            return redirect(request.args.get("next") or url_for("home"))
        flash("账号或密码错误")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "").strip()
        p2 = request.form.get("password2", "").strip()
        name = request.form.get("display_name", "").strip() or u
        if not u or not p:
            flash("请填写账号和密码")
        elif p != p2:
            flash("两次输入的密码不一致")
        elif len(p) < 6:
            flash("密码长度至少6位")
        else:
            conn = get_conn()
            cur = conn.execute("SELECT id FROM users WHERE username=?", (u,))
            if cur.fetchone():
                flash("该账号已被注册")
            else:
                conn.execute(
                    "INSERT INTO users (username, password_hash, display_name, created_at) "
                    "VALUES (?,?,?,?,?)",
                    (u, generate_password_hash(p), name,
                     datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                )
            flash("注册成功，请登录")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/home")
@login_required
def home():
    return render_template("home.html")


# ---------------- 主路由 ----------------
@app.route("/")
@login_required
def index():
    sel_industry = request.args.get("industry", "")
    sel_type = request.args.get("type", "")
    questions = fetch_questions(sel_industry or None, sel_type or None)
    conn = get_conn()
    surveys = [dict(r) for r in conn.execute(
        "SELECT token, title, industry, created_at FROM surveys ORDER BY created_at DESC").fetchall()]

    groups, order = {}, []
    for q in questions:
        m = re.match(r"^\[(.+?)｜(.+?)\]\s*(.*)$", q["title"])
        if m:
            stage, role, body = m.group(1), m.group(2), m.group(3)
        else:
            stage, role, body = "其他", "", q["title"]
        q["stage"], q["role"], q["body"] = stage, role, body
        if stage not in groups:
            groups[stage] = []
            order.append(stage)
        groups[stage].append(q)

    return render_template("index.html", groups=groups, order=order,
                           industries=industry_list(), sel_industry=sel_industry,
                           sel_type=sel_type, surveys=surveys)


@app.route("/create", methods=["POST"])
@login_required
def create():
    title = request.form.get("title", "").strip()
    industry = request.form.get("industry", "").strip() or None
    picked = request.form.getlist("qids")
    if not title:
        flash("请填写问卷名称")
        return redirect(url_for("index"))
    if not picked:
        flash("请至少勾选一道题目")
        return redirect(url_for("index"))
    token = secrets.token_urlsafe(16)
    conn = get_conn()
    conn.execute("INSERT INTO surveys (token, title, industry, created_at) VALUES (?,?,?,?)",
                 (token, title, industry, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    for idx, qid in enumerate(picked, start=1):
        conn.execute("INSERT INTO survey_questions (survey_token, question_id, sort_order) VALUES (?,?,?)",
                     (token, qid, idx))
    return redirect(url_for("index"))


@app.route("/s/<token>")
def fill(token):
    conn = get_conn()
    cur = conn.execute("SELECT token, title, industry FROM surveys WHERE token=?", (token,))
    survey = cur.fetchone()
    if not survey:
        abort(404)
    survey = dict(survey)
    cur = conn.execute(
        "SELECT q.id, q.industry, q.type, q.title, q.options, q.required "
        "FROM survey_questions sq JOIN questions q ON q.id = sq.question_id "
        "WHERE sq.survey_token=? ORDER BY sq.sort_order", (token,))
    questions = [dict(r) for r in cur.fetchall()]
    for q in questions:
        if isinstance(q["options"], str):
            q["options"] = json.loads(q["options"])
    return render_template("fill.html", survey=survey, questions=questions, token=token)


@app.route("/s/<token>/submit", methods=["POST"])
def submit(token):
    r_name = request.form.get("respondent_name", "").strip()
    r_phone = request.form.get("respondent_phone", "").strip()
    if not r_name or not r_phone:
        flash("请先填写姓名和联系电话")
        return redirect(url_for("fill", token=token))
    conn = get_conn()
    cur = conn.execute(
        "SELECT question_id, required FROM survey_questions sq "
        "JOIN questions q ON q.id = sq.question_id WHERE sq.survey_token=?", (token,))
    rows = cur.fetchall()
    if not rows:
        abort(404)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for r in rows:
        qid = r["question_id"]
        ans = request.form.get(f"answer_{qid}", "").strip()
        remark = request.form.get(f"remark_{qid}", "").strip()
        if r["required"] and not ans:
            flash(f"题目 {qid} 为必答题，请判断后再提交")
            return redirect(url_for("fill", token=token))
        if ans:
            conn.execute(
                "INSERT INTO answers (survey_token, question_id, answer, remark, "
                "respondent_name, respondent_phone, answered_at) VALUES (?,?,?,?,?,?,?)",
                (token, qid, ans, remark, r_name, r_phone, now))
    return render_template("done.html", token=token, name=r_name)


@app.route("/s/<token>/result")
@login_required
def result(token):
    conn = get_conn()
    cur = conn.execute("SELECT token, title FROM surveys WHERE token=?", (token,))
    survey = cur.fetchone()
    if not survey:
        abort(404)
    survey = dict(survey)
    cur = conn.execute(
        "SELECT q.id, q.title, q.type, q.options, a.answer, a.remark, "
        "a.respondent_name, a.respondent_phone, a.answered_at "
        "FROM survey_questions sq JOIN questions q ON q.id = sq.question_id "
        "LEFT JOIN answers a ON a.survey_token = sq.survey_token AND a.question_id = q.id "
        "WHERE sq.survey_token=? ORDER BY sq.sort_order, a.answered_at", (token,))
    rows = [dict(r) for r in cur.fetchall()]

    grouped, order = {}, []
    for r in rows:
        key = r["id"]
        if key not in grouped:
            opts = r["options"]
            if isinstance(opts, str):
                opts = json.loads(opts)
            grouped[key] = {"title": r["title"], "type": r["type"], "options": opts, "answers": []}
            order.append(key)
        if r["answer"] is not None:
            grouped[key]["answers"].append({
                "answer": r["answer"], "remark": r.get("remark") or "",
                "name": r.get("respondent_name") or "", "phone": r.get("respondent_phone") or "",
                "at": r["answered_at"]})

    stats, total_respondents = {}, 0
    for key in order:
        item = grouped[key]
        ans_list = item["answers"]
        if item["type"] == "judge":
            counter = {}
            for a in ans_list:
                counter[a["answer"]] = counter.get(a["answer"], 0) + 1
            total = len(ans_list)
            dist = []
            for opt in item["options"]:
                cnt = counter.get(opt, 0)
                pct = round(cnt * 100 / total, 1) if total else 0
                dist.append({"opt": opt, "cnt": cnt, "pct": pct})
            for opt, cnt in counter.items():
                if opt not in item["options"]:
                    pct = round(cnt * 100 / total, 1) if total else 0
                    dist.append({"opt": opt, "cnt": cnt, "pct": pct})
            stats[key] = {"type": "judge", "total": total, "dist": dist}
        else:
            stats[key] = {"type": "open", "total": len(ans_list)}
        total_respondents = max(total_respondents, len(ans_list))

    return render_template("result.html", survey=survey, grouped=grouped,
                           order=order, stats=stats, total_respondents=total_respondents)


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
