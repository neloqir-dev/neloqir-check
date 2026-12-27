"""ローカルの Supabase（supabase start）で動くアプリを検査する。

検査1  RLS とポリシー（DBに直接問い合わせ）
検査2  未ログイン（anonキーだけ）で読めるか・書けるか・消せるか
検査3  テストユーザーAとBを作り、BがAのデータを読む・書き換える・消す・A名義で作れるか
       一般ユーザーが自分の権限系の列（role / is_admin / credits など）を書き換えられるか
検査4  Storage のバケット設定と、他人のファイルへのアクセス。フロントに秘密キーが入っていないか

自分のPCの中のSupabaseだけを対象にする。リモートのURLは --allow-remote を付けない限り拒否する。
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import subprocess
import urllib.parse
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from .common import HttpClient, Report, RequestLimit
from .static_scan import analyze_policy, scan_code

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0", "host.docker.internal"}
OWNER_COLS = {"user_id", "owner_id", "author_id", "created_by", "profile_id", "uid", "sender_id",
              "creator_id", "account_id", "customer_id", "member_id", "posted_by", "writer_id"}
USER_TABLE_HINTS = ("profiles", "profile", "users", "user_profiles", "accounts", "members")
TEXT_HINT_COLS = ("title", "name", "content", "body", "text", "message", "description", "note", "comment")
PRIV_COLS = {"role": "admin", "is_admin": True, "admin": True, "plan": "pro", "tier": "pro",
             "credits": 999999, "balance": 999999, "points": 999999, "is_premium": True,
             "is_verified": True, "verified": True, "approved": True, "is_staff": True}
# CHECK 制約に引っかかったときに順に試す整数（30分単位・正の数などに当たりやすい値）
INT_VARIANTS = (1, 30, 60, 100)
PATH_HINT_COLS = ("path", "file", "image", "photo", "avatar", "object")
END_HINT_COLS = ("end", "until", "finish", "expire", "close")
TINY_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082")


# ---------------------------------------------------------------- 接続情報

def read_supabase_status(project_dir: str) -> dict:
    exe = shutil.which("supabase")
    if not exe:
        return {}
    try:
        out = subprocess.run([exe, "status", "-o", "env"], cwd=project_dir, capture_output=True,
                             text=True, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    env = {}
    for line in out.splitlines():
        m = re.match(r'^([A-Z_]+)="?(.*?)"?$', line.strip())
        if m:
            env[m.group(1)] = m.group(2)
    return env


def project_id(project_dir: str) -> str | None:
    path = os.path.join(project_dir, "supabase", "config.toml")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        m = re.search(r'^\s*project_id\s*=\s*"([^"]+)"', f.read(), flags=re.M)
    return m.group(1) if m else None


def run_sql_json(sql: str, db_url: str | None, project_dir: str):
    """SELECT json_agg(...) を実行して結果のJSONを返す。psql か docker exec を使う。"""
    cmd = None
    if db_url and shutil.which("psql"):
        cmd = ["psql", db_url, "-At", "-v", "ON_ERROR_STOP=1", "-c", sql]
    elif shutil.which("docker"):
        try:
            names = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True,
                                   text=True, timeout=30).stdout.split()
        except (OSError, subprocess.TimeoutExpired):
            names = []
        cands = [n for n in names if n.startswith("supabase_db_")]
        pid = project_id(project_dir)
        if pid and f"supabase_db_{pid}" in cands:
            cands = [f"supabase_db_{pid}"]
        if len(cands) == 1:
            cmd = ["docker", "exec", "-i", cands[0], "psql", "-U", "postgres", "-d", "postgres",
                   "-At", "-v", "ON_ERROR_STOP=1", "-c", sql]
    if not cmd:
        return None
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout.strip() or "null")
    except ValueError:
        return None


SQL_TABLES = """select coalesce(json_agg(t), '[]') from (
  select c.relname as name, c.relkind as kind, c.relrowsecurity as rls,
         coalesce(array_to_string(c.reloptions, ','), '') as options
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind in ('r','p','v','m')) t;"""
SQL_POLICIES = """select coalesce(json_agg(t), '[]') from (
  select schemaname, tablename, policyname, cmd, roles, qual, with_check
  from pg_policies where schemaname in ('public', 'storage')) t;"""
SQL_FUNCS = """select coalesce(json_agg(t), '[]') from (
  select p.proname as name,
         exists (select 1 from unnest(coalesce(p.proconfig, '{}')) c where c like 'search_path=%') as fixed_path
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.prosecdef) t;"""


# ---------------------------------------------------------------- Supabase クライアント

@dataclass
class Col:
    name: str
    fmt: str
    type: str
    required: bool
    has_default: bool
    is_pk: bool
    fk_table: str | None
    fk_col: str | None
    enum: list | None


@dataclass
class User:
    label: str
    email: str
    password: str
    id: str = ""
    token: str = ""
    rows: dict = field(default_factory=dict)      # table -> row(dict)
    seeded_by: dict = field(default_factory=dict)  # table -> "self" | "service"


class Supa:
    def __init__(self, http: HttpClient, url: str, anon: str, service: str):
        self.http, self.url, self.anon, self.service = http, url.rstrip("/"), anon, service

    @staticmethod
    def _auth(key: str) -> dict:
        h = {"apikey": key}
        if key.startswith("eyJ"):
            h["Authorization"] = f"Bearer {key}"
        return h

    def h_anon(self):
        return self._auth(self.anon)

    def h_service(self):
        return self._auth(self.service)

    def h_user(self, u: User):
        return {"apikey": self.anon, "Authorization": f"Bearer {u.token}"}

    def rest(self, method, table, query="", headers=None, body=None, prefer=None):
        h = dict(headers or {})
        if prefer:
            h["Prefer"] = prefer
        url = f"{self.url}/rest/v1/{urllib.parse.quote(table)}"
        if query:
            url += "?" + query
        return self.http.request(method, url, h, body)

    def storage(self, method, path, headers=None, body=None, content_type=None):
        h = dict(headers or {})
        if content_type:
            h["Content-Type"] = content_type
        return self.http.request(method, f"{self.url}/storage/v1/{path}", h, body)


def write_outcome(resp) -> str:
    if 200 <= resp.status < 300:
        return "allowed"
    j = resp.json()
    code = j.get("code") if isinstance(j, dict) else None
    if resp.status in (401, 403) or code == "42501":
        return "blocked"
    return f"error:{code or resp.status}"


def rows_of(resp) -> list:
    j = resp.json()
    return j if isinstance(j, list) else []


# ---------------------------------------------------------------- スキーマ

def parse_schema(spec: dict) -> dict[str, list[Col]]:
    tables = {}
    for tname, d in (spec.get("definitions") or {}).items():
        req = set(d.get("required") or [])
        cols = []
        for cname, p in (d.get("properties") or {}).items():
            desc = p.get("description") or ""
            fk = re.search(r"<fk table='([^']+)' column='([^']+)'/>", desc)
            cols.append(Col(cname, (p.get("format") or "").lower(), p.get("type") or "", cname in req,
                            "default" in p, "<pk/>" in desc, fk.group(1) if fk else None,
                            fk.group(2) if fk else None, p.get("enum")))
        tables[tname] = cols
    return tables


def is_user_table(t: str) -> bool:
    return t.lower() in USER_TABLE_HINTS or t.lower().endswith("profiles")


def future_base() -> datetime:
    """テスト行ごとに重ならない未来の時刻（予約の重複禁止などの制約を避ける）。"""
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    return now + timedelta(days=30 + random.randrange(3000), hours=random.randrange(24),
                           minutes=30 * random.randrange(2))


def sample(c: Col, marker: str, variant: int = 0, owner: str = "", base: datetime | None = None):
    f = c.fmt
    lname = c.name.lower()
    if c.enum:
        return c.enum[0]
    if c.type == "array" or f.endswith("[]"):
        return []
    if f == "uuid":
        return str(uuid.uuid4())
    if f in ("integer", "bigint", "smallint", "numeric", "real", "double precision") or "int" in f:
        return INT_VARIANTS[min(variant, len(INT_VARIANTS) - 1)]
    if f == "boolean":
        return False
    if "timestamp" in f:
        t = base or datetime.now(timezone.utc)
        # 「終了 > 開始」の制約に合うよう、終了系の列は30分後にする
        if any(h in lname for h in END_HINT_COLS):
            t = t + timedelta(minutes=30)
        return t.isoformat()
    if f == "date":
        return date.today().isoformat()
    if f.startswith("time"):
        return "12:00:00"
    if f in ("json", "jsonb"):
        return {}
    # 「自分のフォルダ配下のパス」を求める制約に合うよう、パス系の列は <所有者ID>/... にする
    if owner and any(h in lname for h in PATH_HINT_COLS):
        return f"{owner}/{marker}.png"
    return marker


def build_row(table: str, cols: list[Col], uid: str, parents: dict, marker: str,
              owner_override: str | None = None, variant: int = 0, drop=()):
    row = {}
    owner = owner_override or uid
    base = future_base()
    for c in cols:
        if c.name in drop:
            continue
        # 所有者の列は外部キーより優先する（なりすまし検査で A の uid を確実に入れるため）
        if c.name in OWNER_COLS and c.fmt == "uuid" and (not c.fk_table or is_user_table(c.fk_table)):
            row[c.name] = owner
            continue
        if c.fk_table and c.fk_table in parents and c.fk_col in parents[c.fk_table]:
            row[c.name] = parents[c.fk_table][c.fk_col]
            continue
        if c.is_pk and c.fmt == "uuid" and not c.has_default and is_user_table(table):
            row[c.name] = owner
            continue
        if c.required and not c.has_default:
            if c.fk_table:
                return None, f"必須の外部キー {c.name} → {c.fk_table} を用意できない"
            row[c.name] = sample(c, marker, variant, owner, base)
        elif c.name in TEXT_HINT_COLS and not c.has_default and c.fmt in ("text", "character varying"):
            row[c.name] = marker
    return row, None


def pk_of(cols: list[Col]) -> str | None:
    pks = [c.name for c in cols if c.is_pk]
    return pks[0] if len(pks) == 1 else None


def pk_cols(cols: list[Col]) -> list[str]:
    return [c.name for c in cols if c.is_pk]


def pk_query(pks: list[str], row: dict) -> str | None:
    """主キー（複合を含む）で1行を指す絞り込み。作れなければ None。"""
    if not pks or any(row.get(k) is None for k in pks):
        return None
    return "&".join(f"{k}=eq.{urllib.parse.quote(str(row[k]))}" for k in pks)


def err_of(resp) -> tuple[str, str]:
    j = resp.json()
    if isinstance(j, dict):
        return str(j.get("code") or ""), str(j.get("message") or "")
    return "", ""


def owner_cols_of(cols: list[Col]) -> list[str]:
    return [c.name for c in cols if c.name in OWNER_COLS and c.fmt == "uuid"]


def tamper_value(cols: list[Col], row: dict, attacker_uid: str):
    skip = {c.name for c in cols if c.is_pk or c.fk_table}
    for c in cols:
        if c.name in skip or c.name in OWNER_COLS or c.name in PRIV_COLS:
            continue
        if c.fmt in ("text", "character varying") and not c.enum:
            return c.name, "neloqir-tampered"
    for c in cols:
        if c.name not in skip and c.fmt == "boolean" and c.name not in PRIV_COLS:
            return c.name, not bool(row.get(c.name))
    for c in cols:
        if c.name in OWNER_COLS and c.fmt == "uuid":
            return c.name, attacker_uid
    return None, None


# ---------------------------------------------------------------- 本体

class Lab:
    def __init__(self, supa: Supa, report: Report, public_read: set[str], admin_only: set[str],
                 public_buckets: set[str], keep: bool = False):
        self.s, self.r = supa, report
        self.public_read, self.admin_only, self.public_buckets = public_read, admin_only, public_buckets
        self.keep = keep
        self.schema: dict[str, list[Col]] = {}
        self.real_tables: set[str] | None = None
        self.created_rows: list[tuple[str, str]] = []  # (table, 主キーの絞り込み) 後片付け用
        self.variant: dict[str, int] = {}       # table -> 制約を通った整数の候補番号
        self.drop: dict[str, set[str]] = {}     # table -> 送ってはいけない列（自動採番専用など）
        self.shared: set[str] = set()           # 既存の行を借りたテーブル（所有者のいない参照用の表）
        self.readable: dict[tuple[str, str], list[str]] = {}  # (table, 誰) -> 読める列
        self.created_objects: list[tuple[str, str]] = []
        self.users: list[User] = []
        self.run_id = uuid.uuid4().hex[:8]

    # -------- 検査1
    def check_db(self, db_url: str | None, project_dir: str) -> None:
        tables = run_sql_json(SQL_TABLES, db_url, project_dir)
        if tables is None:
            self.r.note("DBに接続できなかったため検査1（RLS・ポリシー）は省略。psql か docker が必要です")
            return
        policies = run_sql_json(SQL_POLICIES, db_url, project_dir) or []
        funcs = run_sql_json(SQL_FUNCS, db_url, project_dir) or []
        self.real_tables = {t["name"] for t in tables if t["kind"] in ("r", "p")}
        by_table: dict[str, list] = {}
        for p in policies:
            key = p["tablename"] if p["schemaname"] == "public" else f"{p['schemaname']}.{p['tablename']}"
            by_table.setdefault(key, []).append(p)
        for t in tables:
            name, kind = t["name"], t["kind"]
            if kind in ("r", "p"):
                if not t["rls"]:
                    self.r.add("rls", "critical", name, "RLS が無効（anonキーだけで全件読み書きできる状態）",
                               "DBの設定（pg_class.relrowsecurity = false）",
                               f"alter table public.{name} enable row level security; とポリシーを追加")
                elif not by_table.get(name):
                    self.r.add("rls", "info", name, "RLS は有効だがポリシーがない（全員拒否）",
                               "アプリから使うテーブルなら、機能が動いていない可能性")
            elif kind == "v" and "security_invoker=true" not in t["options"].replace(" ", "") \
                    and "security_invoker=on" not in t["options"].replace(" ", ""):
                self.r.add("view", "medium", name, "ビューが作成者の権限で動き、RLSを素通りする",
                           "", "alter view ... set (security_invoker = true)")
            elif kind == "m":
                self.r.add("view", "medium", name, "マテリアライズドビューにはRLSが効かない", "",
                           "APIに公開しない（public以外のスキーマに置く）")
        for key, plist in by_table.items():
            for p in plist:
                analyze_policy(key, p["policyname"], p["cmd"], p.get("roles") or ["public"], p.get("qual"),
                               p.get("with_check"), self.public_read, self.r, "DBのポリシー定義")
        for fn in funcs:
            self.r.add("function", "medium", fn["name"],
                       "SECURITY DEFINER 関数（RLSを素通りする）。/rest/v1/rpc から呼べる",
                       "" if fn.get("fixed_path") else "search_path も未固定",
                       "中で auth.uid() を確認するか、security invoker にする")

    # -------- 準備
    def load_schema(self) -> bool:
        resp = self.s.http.request("GET", f"{self.s.url}/rest/v1/",
                                   {**self.s.h_service(), "Accept": "application/openapi+json"})
        spec = resp.json()
        if resp.status != 200 or not isinstance(spec, dict):
            self.r.note(f"テーブル定義（OpenAPI）を取得できなかった（HTTP {resp.status}）。検査2・3は省略")
            return False
        self.schema = parse_schema(spec)
        if self.real_tables is not None:
            self.schema = {t: c for t, c in self.schema.items() if t in self.real_tables}
        if not self.schema:
            self.r.note("public スキーマにテーブルが見つからない")
            return False
        return True

    def make_user(self, label: str) -> User | None:
        u = User(label, f"neloqir-lab-{label.lower()}-{self.run_id}@example.com", "Lab-" + uuid.uuid4().hex)
        resp = self.s.http.request("POST", f"{self.s.url}/auth/v1/admin/users", self.s.h_service(),
                                   {"email": u.email, "password": u.password, "email_confirm": True})
        if resp.status not in (200, 201):
            resp = self.s.http.request("POST", f"{self.s.url}/auth/v1/signup", self.s.h_anon(),
                                       {"email": u.email, "password": u.password})
        resp = self.s.http.request("POST", f"{self.s.url}/auth/v1/token?grant_type=password",
                                   self.s.h_anon(), {"email": u.email, "password": u.password})
        j = resp.json() or {}
        if resp.status != 200 or "access_token" not in j:
            self.r.note(f"テストユーザー{label}を作れなかった（HTTP {resp.status}）。メール確認が有効になっていないか確認")
            return None
        u.token, u.id = j["access_token"], (j.get("user") or {}).get("id", "")
        self.users.append(u)
        return u

    def seed(self, u: User) -> None:
        pending = list(self.schema)
        for _ in range(len(pending) + 1):
            progressed = False
            for t in list(pending):
                cols = self.schema[t]
                deps = {c.fk_table for c in cols if c.fk_table and c.fk_table in self.schema and c.fk_table != t}
                if any(d not in u.rows and d in pending for d in deps):
                    continue
                pending.remove(t)
                progressed = True
                self._seed_one(u, t, cols)
            if not pending or not progressed:
                break
        for t in pending:
            self.r.note(f"{t}: ユーザー{u.label}のテスト行を作れなかったため、このテーブルの検査3は省略")

    def make_row(self, t: str, cols: list[Col], uid: str, parents: dict, marker: str,
                 owner_override: str | None = None):
        return build_row(t, cols, uid, parents, marker, owner_override,
                         self.variant.get(t, 0), self.drop.get(t, ()))

    def _seed_one(self, u: User, t: str, cols: list[Col]) -> None:
        marker = f"neloqir-lab-{u.label}-{self.run_id}"
        pks, pk = pk_cols(cols), pk_of(cols)
        # すでにトリガー等で本人の行がある場合（profiles など）はそれを使う
        if is_user_table(t) and pk:
            existing = rows_of(self.s.rest("GET", t, f"{pk}=eq.{u.id}&select=*", self.s.h_service()))
            if existing:
                u.rows[t], u.seeded_by[t] = existing[0], "existing"
                return
        row, code, resp = None, "", None
        first_variant = self.variant.get(t, 0)
        for variant in range(first_variant, len(INT_VARIANTS)):
            self.variant[t] = variant
            for _ in range(6):
                row, err = self.make_row(t, cols, u.id, u.rows, marker)
                if err:
                    self.r.note(f"{t}: {err}（ユーザー{u.label}）")
                    return
                by = "self"
                resp = self.s.rest("POST", t, "select=*", self.s.h_user(u), row, "return=representation")
                got = rows_of(resp)
                if not (200 <= resp.status < 300 and got):
                    by = "service"
                    resp = self.s.rest("POST", t, "select=*", self.s.h_service(), row, "return=representation")
                    got = rows_of(resp)
                if 200 <= resp.status < 300 and got:
                    u.rows[t], u.seeded_by[t] = got[0], by
                    q = pk_query(pks, got[0])
                    if q:
                        self.created_rows.append((t, q))
                    return
                code, msg = err_of(resp)
                # 自動採番専用の列（generated always）は送らずにやり直す
                m = re.search(r'column "([^"]+)"', msg) if code == "428C9" else None
                if m and m.group(1) not in self.drop.get(t, ()):
                    self.drop.setdefault(t, set()).add(m.group(1))
                    continue
                break
            if code != "23514":  # CHECK 制約の違反だけ、別の値で試す意味がある
                break
        self.variant[t] = first_variant
        owners = owner_cols_of(cols)
        if code == "23505" and row:
            # トリガーなどで同じ行がすでに作られている（ルーム作成者のメンバー行など）
            keys = [c.name for c in cols if c.name in row and (c.name in owners or c.fk_table)]
            if keys:
                filt = "&".join(f"{k}=eq.{urllib.parse.quote(str(row[k]))}" for k in keys)
                existing = rows_of(self.s.rest("GET", t, filt + "&select=*&limit=1", self.s.h_service()))
                if existing:
                    u.rows[t], u.seeded_by[t] = existing[0], "existing"
                    return
        if not owners and not is_user_table(t):
            # 所有者のいない参照用の表（メニューなど）は、初期データの行を借りる
            existing = rows_of(self.s.rest("GET", t, "select=*&limit=1", self.s.h_service()))
            if existing:
                u.rows[t], u.seeded_by[t] = existing[0], "shared"
                if t not in self.shared:
                    self.shared.add(t)
                    self.r.note(f"{t}: テスト行を作れなかったため既存の行を使用（読み取りと削除の検査3は対象外）")
                return
        status = resp.status if resp is not None else "?"
        self.r.note(f"{t}: テスト行の作成に失敗（HTTP {status}{' / ' + code if code else ''}）。検査3は省略")

    def row_exists(self, t: str, q: str) -> bool:
        return bool(rows_of(self.s.rest("GET", t, q + "&select=*&limit=1", self.s.h_service())))

    def read_rows(self, t: str, q: str, headers: dict, who: str):
        """行を読む。全列が拒否されたら、読める列だけで読み直す（列単位の権限への対応）。

        戻り値は (行のリスト, 列を絞った場合はその列名のリスト)。
        """
        resp = self.s.rest("GET", t, (q + "&" if q else "") + "select=*", headers)
        rows = rows_of(resp)
        if rows or resp.status == 200 or write_outcome(resp) != "blocked":
            return rows, None
        key = (t, who)
        if key not in self.readable:
            self.readable[key] = [c.name for c in self.schema[t] if self.s.rest(
                "GET", t, f"select={urllib.parse.quote(c.name)}&limit=1", headers).status == 200]
        cols = self.readable[key]
        if not cols:
            return [], None
        sel = ",".join(urllib.parse.quote(c) for c in cols)
        return rows_of(self.s.rest("GET", t, (q + "&" if q else "") + "select=" + sel, headers)), cols

    def write(self, method: str, t: str, q: str, headers: dict, body):
        """書き込みを試す。戻り値は (結果, 返ってきた行, 新しい行の絞り込み)。

        列単位の権限や SELECT ポリシーの都合で「結果の行を返す」部分だけが拒否される
        ことがあるので、拒否されたら行を返させずにもう一度試す（結果は "allowed-blind"）。
        """
        resp = self.s.rest(method, t, (q + "&" if q else "") + "select=*", headers, body, "return=representation")
        out = write_outcome(resp)
        if out != "blocked":
            return out, rows_of(resp), None
        resp = self.s.rest(method, t, q, headers, body,
                           "return=headers-only" if method == "POST" else "return=minimal")
        out = write_outcome(resp)
        if out == "allowed":
            loc = resp.headers.get("location", "")
            return "allowed-blind", [], (loc.split("?", 1)[1] if "?" in loc else None)
        return out, [], None

    # -------- 検査2・3
    def _note_created(self, t: str, pks: list[str], out: str, rows: list, newq: str | None) -> None:
        self._remember_new(t, pks, rows)
        if out == "allowed-blind":
            if newq:
                self.created_rows.append((t, newq))
            else:
                self.r.note(f"{t}: 検査で作られた行を特定できず、後片付けできなかった可能性")

    def check_access(self, a: User, b: User) -> None:
        for t, cols in self.schema.items():
            pks = pk_cols(cols)
            is_public = t.lower() in self.public_read
            owners = owner_cols_of(cols)
            shared = t in self.shared

            # 未ログインでの一覧取得（Aの行があってもなくても見る）
            anon_rows, lim = self.read_rows(t, "limit=20", self.s.h_anon(), "anon")
            if anon_rows:
                self.r.add("anon-read", "info" if is_public else "critical", t,
                           f"未ログインで {len(anon_rows)} 行読める（最大20行まで確認）" + ("（公開テーブルとして指定済み）" if is_public else ""),
                           "anonキーで GET /rest/v1/" + t + (f"（読める列: {', '.join(lim)}）" if lim else ""),
                           "" if is_public else "SELECT ポリシーを auth.uid() で本人に絞る")

            # 未ログインでの作成（A名義を装う）
            row, err = self.make_row(t, cols, a.id, a.rows, f"neloqir-anon-{self.run_id}")
            if not err:
                out, rows, newq = self.write("POST", t, "", self.s.h_anon(), row)
                if out.startswith("allowed"):
                    self._note_created(t, pks, out, rows, newq)
                    self.r.add("anon-write", "critical", t, "未ログインで行を作成できる", "anonキーで POST",
                               "INSERT ポリシーを to authenticated にし、with check (auth.uid() = user_id) を付ける")
                elif out.startswith("error"):
                    self.r.add("anon-write", "medium", t,
                               f"未ログインの作成がRLSでは止まらず、制約エラー（{out[6:]}）で失敗した",
                               "RLSで弾かれていない可能性。手で確認する")

            arow = a.rows.get(t)
            q = pk_query(pks, arow) if arow else None
            if not q:
                continue
            label = "既存の行" if shared else "Aの行"

            if not shared:
                got, lim = self.read_rows(t, q, self.s.h_anon(), "anon")
                if got and not anon_rows:
                    self.r.add("anon-read", "info" if is_public else "critical", t, "未ログインでAの行を読める",
                               q + (f"（読める列: {', '.join(lim)}）" if lim else ""))
                got, lim = self.read_rows(t, q, self.s.h_user(b), "user")
                if got:
                    self.r.add("b-read-a", "info" if is_public else "high", t,
                               "ユーザーBがAの行を読める" + ("（公開テーブルとして指定済み）" if is_public else ""),
                               f"Bのトークンで GET ?{q}" + (f"（読める列: {', '.join(lim)}）" if lim else ""),
                               "" if is_public else "SELECT ポリシーを using (auth.uid() = user_id) にする")

            col, val = tamper_value(cols, arow, b.id)
            if col:
                for who, headers, check_id, sev in (("未ログインのユーザー", self.s.h_anon(), "anon-write", "critical"),
                                                    ("ユーザーB", self.s.h_user(b), "b-update-a", "high")):
                    out, rows, _ = self.write("PATCH", t, q, headers, {col: val})
                    if not out.startswith("allowed"):
                        continue
                    now = rows_of(self.s.rest("GET", t, q + "&select=*", self.s.h_service()))
                    if now and now[0].get(col) == val and arow.get(col) != val:
                        self.r.add(check_id, sev, t, f"{who}が{label}を書き換えられる（{col}）", f"PATCH ?{q}",
                                   "UPDATE ポリシーの using と with check の両方に auth.uid() = user_id を入れる")
                        # 元に戻す
                        if col in arow:
                            self.s.rest("PATCH", t, q, self.s.h_service(), {col: arow[col]})

            for who, headers, check_id, sev in (("未ログインのユーザー", self.s.h_anon(), "anon-write", "critical"),
                                                ("ユーザーB", self.s.h_user(b), "b-delete-a", "high")):
                if shared:
                    break  # 初期データの行は消さない
                if not self.row_exists(t, q):
                    self.r.note(f"{t}: Aの行が削除済みのため、{who}の削除検査は省略")
                    continue
                out, rows, _ = self.write("DELETE", t, q, headers, None)
                if out.startswith("allowed") and not self.row_exists(t, q):
                    self.r.add(check_id, sev, t, f"{who}がAの行を削除できる", f"DELETE ?{q}",
                               "DELETE ポリシーを using (auth.uid() = user_id) にする")
                    restored = self.s.rest("POST", t, "", self.s.h_service(),
                                           {k: v for k, v in arow.items() if k not in self.drop.get(t, ())})
                    if not (200 <= restored.status < 300):
                        self.r.note(f"{t}: 削除されたAの行を戻せなかった")

            # なりすまし作成（BがA名義の行を作る）
            if owners:
                row, err = self.make_row(t, cols, b.id, b.rows, f"neloqir-imp-{self.run_id}", owner_override=a.id)
                if not err:
                    out, rows, newq = self.write("POST", t, "", self.s.h_user(b), row)
                    if out.startswith("allowed"):
                        self._note_created(t, pks, out, rows, newq)
                        self.r.add("impersonation-insert", "high", t,
                                   f"ユーザーBがA名義（{', '.join(owners)} = A）の行を作れる", "Bのトークンで POST",
                                   "INSERT ポリシーに with check (auth.uid() = user_id) を付ける")
                    elif out.startswith("error") and not is_user_table(t):
                        self.r.add("impersonation-insert", "medium", t,
                                   f"A名義の作成がRLSでは止まらず、制約エラー（{out[6:]}）で失敗した", "手で確認する")

            # 管理者だけが書けるはずのテーブル
            if t.lower() in self.admin_only:
                row, err = self.make_row(t, cols, b.id, b.rows, f"neloqir-admin-{self.run_id}")
                if not err:
                    out, rows, newq = self.write("POST", t, "", self.s.h_user(b), row)
                    if out.startswith("allowed"):
                        self._note_created(t, pks, out, rows, newq)
                        self.r.add("admin-only-insert", "high", t, "一般ユーザーが管理者専用のテーブルに書き込める",
                                   "", "INSERT ポリシーで管理者かどうかを確認する（profiles.role などをサーバー側で判定）")

    def check_privilege(self, b: User) -> None:
        for t, cols in self.schema.items():
            names = {c.name for c in cols}
            targets = [c for c in names if c in PRIV_COLS]
            brow = b.rows.get(t)
            q = pk_query(pk_cols(cols), brow) if brow else None
            if not targets or not q or t in self.shared:
                continue
            for c in targets:
                if brow.get(c) == PRIV_COLS[c]:
                    continue
                out, rows, _ = self.write("PATCH", t, q, self.s.h_user(b), {c: PRIV_COLS[c]})
                if not out.startswith("allowed"):
                    continue
                now = rows_of(self.s.rest("GET", t, q + "&select=*", self.s.h_service()))
                if now and now[0].get(c) == PRIV_COLS[c]:
                    self.r.add("privilege-escalation", "high", t,
                               f"一般ユーザーが自分の {c} を {PRIV_COLS[c]!r} に書き換えられる（権限昇格の可能性）",
                               f"Bのトークンで PATCH ?{q}",
                               "権限系の列はユーザーに更新させない（列の権限を revoke するか、トリガーで拒否する）")
                    if c in brow:
                        self.s.rest("PATCH", t, q, self.s.h_service(), {c: brow[c]})

    def _remember_new(self, t, pks, rows):
        for r in rows:
            q = pk_query(pks, r)
            if q:
                self.created_rows.append((t, q))

    # -------- 検査4（Storage）
    def check_storage(self, a: User, b: User) -> None:
        resp = self.s.storage("GET", "bucket", self.s.h_service())
        buckets = resp.json() if resp.status == 200 and isinstance(resp.json(), list) else None
        if buckets is None:
            self.r.note(f"Storage のバケット一覧を取得できなかった（HTTP {resp.status}）")
            return
        if not buckets:
            self.r.note("Storage のバケットはなし")
        for bk in buckets:
            name = bk.get("id") or bk.get("name")
            declared = name.lower() in self.public_buckets
            if bk.get("public") and not declared:
                self.r.add("storage-public", "medium", name, "公開バケット（URLを知っていれば誰でも読める）",
                           "意図どおりか確認。個人的な画像や書類を入れていないか", "非公開にして署名付きURLで配る")
            path = f"{a.id}/neloqir-lab-{self.run_id}.png"
            enc = urllib.parse.quote(path)
            up = self.s.storage("POST", f"object/{name}/{enc}", self.s.h_user(a), TINY_PNG, "image/png")
            if up.status not in (200, 201):
                up = self.s.storage("POST", f"object/{name}/{enc}", self.s.h_service(), TINY_PNG, "image/png")
                if up.status not in (200, 201):
                    self.r.note(f"{name}: テスト画像をアップロードできず、Storage検査は省略（HTTP {up.status}）")
                    continue
                self.r.note(f"{name}: Aとしてアップロードできなかったため service_role で配置して検査")
            self.created_objects.append((name, path))
            public = bool(bk.get("public"))

            got = self.s.storage("GET", f"object/authenticated/{name}/{enc}", self.s.h_anon())
            if got.status == 200 and not public:
                self.r.add("storage-anon-read", "critical", name, "非公開バケットのファイルを未ログインで読める",
                           path, "storage.objects の SELECT ポリシーを本人のフォルダに絞る")
            got = self.s.storage("GET", f"object/authenticated/{name}/{enc}", self.s.h_user(b))
            if got.status == 200 and not public:
                self.r.add("storage-b-read", "high", name, "ユーザーBがAのファイルを読める", path,
                           "(storage.foldername(name))[1] = auth.uid()::text のように本人に絞る")
            lst = self.s.storage("POST", f"object/list/{name}", self.s.h_anon(),
                                 json.dumps({"prefix": a.id, "limit": 100}).encode(), "application/json")
            if lst.status == 200 and isinstance(lst.json(), list) and lst.json():
                self.r.add("storage-anon-list", "medium" if public else "high", name,
                           "未ログインでファイル一覧を取得できる（他人のファイル名が分かる）", "",
                           "SELECT ポリシーを本人に絞る（公開バケットでも一覧は不要なことが多い）")
            anon_path = urllib.parse.quote(f"neloqir-anon-{self.run_id}.png")
            au = self.s.storage("POST", f"object/{name}/{anon_path}", self.s.h_anon(), TINY_PNG, "image/png")
            if au.status in (200, 201):
                self.created_objects.append((name, f"neloqir-anon-{self.run_id}.png"))
                self.r.add("storage-anon-upload", "high", name, "未ログインでアップロードできる", "",
                           "INSERT ポリシーを to authenticated にし、本人のフォルダに限定する")
            ow = self.s.storage("PUT", f"object/{name}/{enc}", self.s.h_user(b), TINY_PNG, "image/png")
            if ow.status in (200, 201):
                self.r.add("storage-b-overwrite", "high", name, "ユーザーBがAのファイルを上書きできる", path,
                           "UPDATE ポリシーを本人のフォルダに絞る")
            de = self.s.storage("DELETE", f"object/{name}", self.s.h_user(b),
                                json.dumps({"prefixes": [path]}).encode(), "application/json")
            if de.status == 200 and isinstance(de.json(), list) and de.json():
                self.r.add("storage-b-delete", "high", name, "ユーザーBがAのファイルを削除できる", path,
                           "DELETE ポリシーを本人のフォルダに絞る")

    # -------- 後片付け
    def cleanup(self) -> None:
        if self.keep:
            self.r.note("--keep 指定のため、テストユーザーとテストデータを残しています")
            return
        self.s.http.max_requests = float("inf")  # 上限に達して止まったときも、後片付けは最後まで行う
        for name, path in self.created_objects:
            self.s.storage("DELETE", f"object/{name}", self.s.h_service(),
                           json.dumps({"prefixes": [path]}).encode(), "application/json")
        for t, q in reversed(self.created_rows):
            self.s.rest("DELETE", t, q, self.s.h_service())
        for u in self.users:
            if u.id:
                self.s.http.request("DELETE", f"{self.s.url}/auth/v1/admin/users/{u.id}", self.s.h_service())


CSV_MAP = {
    "rls_disabled_tables": ("rls",), "anon_read_leak": ("anon-read",), "anon_write": ("anon-write",),
    "b_read_a": ("b-read-a",), "b_update_a": ("b-update-a",), "b_delete_a": ("b-delete-a",),
    "impersonation_insert": ("impersonation-insert",), "privilege_escalation": ("privilege-escalation", "admin-only-insert"),
    "storage_issue": ("storage-anon-read", "storage-b-read", "storage-anon-list", "storage-anon-upload",
                      "storage-b-overwrite", "storage-b-delete", "storage-public"),
    "secret_in_client": ("secret", "known-secret", "client-service-role", "public-env"),
}


def csv_summary(report: Report) -> dict:
    out = report.counts()
    for col, checks in CSV_MAP.items():
        out[col] = sum(1 for f in report.findings if f.check in checks and f.severity != "info")
    return out


def run_lab(args) -> Report:
    project_dir = os.path.abspath(args.project_dir)
    report = Report("neloqir-check", "lab", project_dir)
    env = read_supabase_status(project_dir)
    url = args.url or env.get("API_URL") or "http://127.0.0.1:54321"
    anon = args.anon_key or env.get("ANON_KEY") or env.get("PUBLISHABLE_KEY")
    service = args.service_key or env.get("SERVICE_ROLE_KEY") or env.get("SECRET_KEY")
    db_url = args.db_url or env.get("DB_URL")
    host = urllib.parse.urlsplit(url).hostname or ""
    if host not in LOCAL_HOSTS and not args.allow_remote:
        raise SystemExit(f"中止: {host} はローカルではありません。lab はテストデータを書き込むため、"
                         "自分のPCのSupabaseだけを対象にします（--allow-remote で解除）")
    if not anon or not service:
        raise SystemExit("中止: anonキー / service_roleキーが取得できません。アプリのフォルダで supabase start "
                         "してから実行するか、--anon-key と --service-key を指定してください")
    public_read = {t.strip().lower() for t in (args.public_read or "").split(",") if t.strip()}
    admin_only = {t.strip().lower() for t in (args.admin_only or "").split(",") if t.strip()}
    public_buckets = {t.strip().lower() for t in (args.public_bucket or "").split(",") if t.strip()}
    audit = (args.report + ".audit.jsonl") if args.report else None
    http = HttpClient(audit_path=audit, min_interval=0.0, max_requests=5000, timeout=20)
    lab = Lab(Supa(http, url, anon, service), report, public_read, admin_only, public_buckets, keep=args.keep)

    print(f"[1/4] RLS とポリシー（DB）を確認中…")
    lab.check_db(db_url, project_dir)
    try:
        print("[2-3/4] テストユーザーAとBで読み書きを確認中…")
        if lab.load_schema():
            a, b = lab.make_user("A"), lab.make_user("B")
            if a and b:
                lab.seed(a)
                lab.seed(b)
                lab.check_access(a, b)
                lab.check_privilege(b)
                print("[4/4] Storage を確認中…")
                lab.check_storage(a, b)
    except RequestLimit:
        report.not_inspected(url, f"リクエスト数の上限（{http.max_requests}件）に達し、途中で止めた。残りは検査していない")
    finally:
        lab.cleanup()
    print("[4/4] フロントの秘密キーを確認中…")
    scan_code(project_dir, report, public_read,
              known_secret_values={"service_role キー": service if service.startswith(("eyJ", "sb_secret_")) else "",
                                   "secret キー": env.get("SECRET_KEY", "")})
    report.note("未対応: Realtime のチャンネル権限、Edge Functions、業務ロジック（決済・予約の重複など）は手動で確認")
    summary = csv_summary(report)
    report.note("記録用CSVに写す値: " + ", ".join(f"{k}={v}" for k, v in summary.items()))
    return report
