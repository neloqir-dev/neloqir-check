"""コードとビルド成果物の静的検査（ネットワークを使わない）。

- 秘密情報（service_roleキー、AIのAPIキーなど）がコードやフロントのビルドに入っていないか
- 公開される環境変数名（NEXT_PUBLIC_ など）に秘密情報が入っていないか
- .env が Git の管理対象から外れているか
- SQLマイグレーション: RLSの有効化漏れ、無効化、using(true) のポリシー、SECURITY DEFINER、ビュー
- Firebase のルールファイル: if true、テストモードの期限つきルール
"""
from __future__ import annotations

import os
import re

from .common import Report, mask
from .gitignore import GitIgnore
from .secrets import PUBLIC_ENV_SECRET_RE, find_secrets

SKIP_DIRS = {"node_modules", ".git", ".turbo", ".vercel", "venv", ".venv", "__pycache__",
             ".temp", ".dart_tool", "Pods", ".gradle", ".idea", ".vscode"}
TEXT_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".sql", ".rules", ".html", ".htm",
            ".vue", ".svelte", ".astro", ".dart", ".py", ".toml", ".yaml", ".yml", ".plist", ".xml",
            ".kt", ".swift", ".java", ".go", ".rb", ".php", ".txt", ".map"}
# 秘密情報だけを探すファイル（SQL やフロントの判定には使わない）
KEY_EXT = {".pem", ".key", ".p8"}
SECRET_ONLY_EXT = KEY_EXT | {".md", ".mdx", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".ini", ".cfg", ".conf",
                             ".properties", ".tf", ".tfvars", ".ipynb", ".cs", ".rs"}
SECRET_ONLY_NAMES = ("dockerfile", "makefile", "procfile", ".npmrc")
ENV_SAMPLE_EXT = (".example", ".sample", ".template")
CLIENT_DIR_HINTS = (os.sep + ".next" + os.sep + "static", os.sep + "dist" + os.sep, os.sep + "build" + os.sep,
                    os.sep + "out" + os.sep, os.sep + "public" + os.sep)
KEY_BODY_RE = re.compile(r"PRIVATE KEY-----(?:\\[nr]|\s)*[A-Za-z0-9+/=]{40,}")
MAX_FILE = 3_000_000


def secret_only(name: str) -> bool:
    low = name.lower()
    return os.path.splitext(low)[1] in SECRET_ONLY_EXT or low.startswith(SECRET_ONLY_NAMES) or low.endswith(".dockerfile")


def generated_coverage(path: str) -> bool:
    """テストの網羅率の出力か（同じ名前の画面のフォルダは飛ばさない）。"""
    return any(os.path.exists(os.path.join(path, n)) for n in
               ("lcov.info", "lcov-report", "coverage-final.json", "clover.xml", "coverage-summary.json"))


def iter_files(root: str, too_big: list[str] | None = None):
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        parts = set(rel.split(os.sep))
        # .next はフロントに配られる static だけを見る
        if ".next" in parts and "static" not in parts:
            dirnames[:] = [d for d in dirnames if d == "static"]
            if rel.split(os.sep)[-1] != ".next":
                continue
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not (
            d == "coverage" and generated_coverage(os.path.join(dirpath, d)))]
        for name in filenames:
            path = os.path.join(dirpath, name)
            ext = os.path.splitext(name)[1].lower()
            if not (ext in TEXT_EXT or name.startswith(".env") or name.endswith(".rules") or secret_only(name)):
                continue
            try:
                if os.path.getsize(path) > MAX_FILE:
                    if too_big is not None:
                        too_big.append(os.path.relpath(path, root))
                    continue
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    yield path, f.read()
            except OSError:
                continue


def is_client_side(path: str, text: str) -> bool:
    p = os.sep + path
    if any(h in p for h in CLIENT_DIR_HINTS):
        return True
    head = text[:300]
    return "'use client'" in head or '"use client"' in head


# ---------------------------------------------------------------- SQL

def strip_sql_comments(sql: str) -> str:
    sql = re.sub(r"/\*.*?\*/", " ", sql, flags=re.S)
    return re.sub(r"--[^\n]*", " ", sql)


def norm_table(name: str) -> str:
    name = name.strip().strip(";").replace('"', "").lower()
    if name.startswith("public."):
        name = name[len("public."):]
    return name


def paren_after(body: str, keyword_rx: str) -> str | None:
    m = re.search(keyword_rx + r"\s*\(", body, flags=re.I)
    if not m:
        return None
    i = m.end() - 1
    depth = 0
    for j in range(i, len(body)):
        if body[j] == "(":
            depth += 1
        elif body[j] == ")":
            depth -= 1
            if depth == 0:
                return body[i + 1:j].strip()
    return None


UID = r"(?:\(* ?(?:select )?auth\.(?:uid|jwt)\(\)(?: as \w+)? ?\)*)"
LOGGED_IN_RE = re.compile(rf"{UID} is not null|not \(* ?{UID} is null ?\)*")
SERVICE_ONLY_RE = re.compile(r"\(* ?(?:select )?auth\.role\(\)(?: as \w+)? ?\)* ?= ?\(?'service_role'(?:::text)?\)?")


def split_top(e: str, word: str) -> list[str]:
    """かっこと文字列の外にある and / or だけで分ける。"""
    parts, depth, quoted, start, i = [], 0, False, 0, 0
    rx = re.compile(rf"\b{word}\b")
    while i < len(e):
        c = e[i]
        if c == "'":
            quoted = not quoted
        elif not quoted:
            depth += (c == "(") - (c == ")")
            if depth == 0 and (m := rx.match(e, i)):
                parts.append(e[start:i].strip())
                start = i = m.end()
                continue
        i += 1
    return parts + [e[start:].strip()]


def strip_parens(e: str) -> str:
    """全体を包むかっこだけを外す。(a) or (b) は外さない。"""
    while e.startswith("(") and e.endswith(")"):
        depth, quoted = 0, False
        for i, c in enumerate(e):
            if c == "'":
                quoted = not quoted
            elif not quoted:
                depth += (c == "(") - (c == ")")
                if depth == 0:
                    break
        if i != len(e) - 1:
            break
        e = e[1:-1].strip()
    return e


def classify_expr(expr: str | None) -> str:
    """条件のゆるさを分ける: true（全員） / any_logged_in / other（本人確認なし） / owner。"""
    if expr is None:
        return "none"
    e = strip_parens(re.sub(r"\s+", " ", expr.strip().lower()))
    for word, order in (("or", ("true", "any_logged_in", "owner", "other")),   # どれか1つで通る: ゆるいほうに合わせる
                        ("and", ("owner", "other", "any_logged_in", "true"))):  # 全部必要: きびしいほうに合わせる
        parts = split_top(e, word)
        if len(parts) > 1:
            kinds = {classify_expr(p) for p in parts}
            return next(k for k in order if k in kinds)
    if e in ("true", "1 = 1", "1=1"):
        return "true"
    if LOGGED_IN_RE.fullmatch(e):
        return "any_logged_in"
    if "auth.uid()" in e or "auth.jwt()" in e or SERVICE_ONLY_RE.fullmatch(e):
        return "owner"
    if "auth.role()" in e or "'authenticated'" in e:
        return "any_logged_in"
    return "other"


ADMIN_ROLES = {"service_role", "supabase_admin", "postgres"}


def analyze_policy(table: str, name: str, cmd: str, roles: list[str], using: str | None,
                   check: str | None, public_read: set[str], report: Report, where: str) -> None:
    cmd = (cmd or "all").lower()
    roles = [r.lower() for r in (roles or ["public"])]
    if all(r in ADMIN_ROLES for r in roles):
        return  # もともと RLS を素通りする管理用の役割だけが対象で、利用者には何も許していない
    anon_reachable = any(r in ("anon", "public") for r in roles)
    u, c = classify_expr(using), classify_expr(check)
    label = f"{table} / ポリシー「{name}」({cmd}, to {','.join(roles)})"
    writes = cmd in ("insert", "update", "delete", "all")
    tname = table.split(".")[-1]

    if "true" in (u, c):
        if writes:
            report.add("policy", "high", label,
                       f"{'匿名を含む' if anon_reachable else 'ログイン済みの'}全員が書き込み・更新・削除できる条件 (true)",
                       f"{where}", "using / with check に auth.uid() = user_id のような本人条件を入れる")
        elif tname in public_read:
            report.add("policy", "info", label, "誰でも読める設定（公開テーブルとして指定済み）", where)
        else:
            report.add("policy", "medium", label,
                       f"{'誰でも' if anon_reachable else 'ログインした全員が'}読める (using true)。公開する意図か確認",
                       where, "非公開データなら using (auth.uid() = user_id) にする")
        return
    for kind, expr_kind in (("using", u), ("with check", c)):
        if expr_kind == "any_logged_in":
            sev = "high" if writes else ("info" if tname in public_read else "medium")
            report.add("policy", sev, label, f"{kind} が「ログインしていれば誰でも」（auth.role() や auth.uid() is not null など）になっている",
                       where, "auth.uid() で本人に絞る")
        elif expr_kind == "other":
            report.add("policy", "medium", label, f"{kind} の条件に本人確認（auth.uid() / auth.jwt()）が含まれない",
                       where, "条件で他人のデータを除外できているか確認する")
    if cmd == "insert" and c == "none":
        report.add("policy", "high", label, "INSERT ポリシーに with check がない", where,
                   "with check (auth.uid() = user_id) を付けて、他人名義の行を作れないようにする")


TABLE_RE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([\w\".]+)", re.I)
RLS_RE = re.compile(r"alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?([\w\".]+)\s+(enable|disable)\s+row\s+level\s+security", re.I)
POLICY_RE = re.compile(r"create\s+policy\s+(?:\"([^\"]+)\"|(\S+))\s+on\s+([\w\".]+)(.*?);", re.I | re.S)
FUNCTION_RE = re.compile(r"create\s+(?:or\s+replace\s+)?function\s+([\w\".]+)", re.I)
VIEW_RE = re.compile(r"create\s+(?:or\s+replace\s+)?view\s+([\w\".]+)(.*?)\bas\b", re.I | re.S)
DROP_POLICY_RE = re.compile(r"drop\s+policy\s+(?:if\s+exists\s+)?(?:\"([^\"]+)\"|(\S+))\s+on\s+([\w\".]+)", re.I)
DROP_RE = re.compile(r"drop\s+(table|view)\s+(?:if\s+exists\s+)?([\w\".,\s]+?)\s*(?:\b(?:cascade|restrict)\b\s*)?;", re.I)
ROLLBACK_RE = re.compile(r"(?:^|[._-])(?:down|rollback|undo|revert)(?:[._-]|$)", re.I)


def scan_sql_files(files: list[tuple[str, str]], public_read: set[str], report: Report) -> None:
    """ファイル名の順、書かれた順に読み、最後に残っているものだけを報告する。

    「消した」と見なすのは、作ったのと同じフォルダのファイルで、関数の外に書かれた drop だけ。
    取り消し用（down / rollback など）や別フォルダの掃除用 SQL で、残っている問題を隠さないため。
    """
    created: dict[str, str] = {}
    rls_state: dict[str, bool] = {}
    # (種類, 表やビューの名前, ポリシー名, 書かれたファイル, 報告する関数)
    pending: list[tuple[str, str, str, str, object]] = []
    dropped: list[str] = []

    def drop(kind: str, target: str, policy: str, path: str) -> None:
        folder = os.path.dirname(path)

        def gone(p) -> bool:
            same = p[1] == target and os.path.dirname(p[3]) == folder
            if kind == "policy":
                return same and p[0] == "policy" and p[2] == policy
            return same and (p[0] == "view") == (kind == "view")
        hit = any(gone(p) for p in pending)
        pending[:] = [p for p in pending if not gone(p)]
        if kind == "table" and target in created and os.path.dirname(created[target]) == folder:
            hit = True
            del created[target]
            rls_state.pop(target, None)
        if hit:
            dropped.append(target + (f" のポリシー「{policy}」" if policy else ""))

    for path, raw in sorted(files):
        sql = strip_sql_comments(raw)
        bodies = [m.span() for m in re.finditer(r"(\$\w*\$).*?\1", sql, flags=re.S)]
        rollback = bool(ROLLBACK_RE.search(os.path.splitext(os.path.basename(path))[0]))
        events = [(m.start(), kind, m) for kind, rx in (
            ("table", TABLE_RE), ("rls", RLS_RE), ("policy", POLICY_RE), ("function", FUNCTION_RE), ("view", VIEW_RE),
            ("drop-policy", DROP_POLICY_RE), ("drop", DROP_RE)) for m in rx.finditer(sql)]
        for pos, kind, m in sorted(events, key=lambda e: e[0]):
            if kind.startswith("drop"):
                if rollback or any(s <= pos < e for s, e in bodies):
                    continue
                if kind == "drop-policy":
                    drop("policy", norm_table(m.group(3)), m.group(1) or m.group(2), path)
                else:
                    for name in m.group(2).split(","):
                        drop(m.group(1).lower(), norm_table(name), "", path)
            elif kind == "table":
                t = norm_table(m.group(1))
                if "." in t:
                    continue  # public 以外のスキーマは対象外
                created.setdefault(t, path)
                rls_state.setdefault(t, False)
            elif kind == "rls":
                t = norm_table(m.group(1))
                rls_state[t] = m.group(2).lower() == "enable"
                if not rls_state[t]:
                    pending.append(("rls", t, "", path, lambda t=t, path=path: report.add(
                        "rls-sql", "high", t, "マイグレーションで RLS を無効化している", path,
                        "RLSは有効のまま、必要な操作だけをポリシーで許可する")))
            elif kind == "policy":
                name = m.group(1) or m.group(2)
                table = norm_table(m.group(3))
                body = m.group(4)
                cm = re.search(r"\bfor\s+(select|insert|update|delete|all)\b", body, flags=re.I)
                rm = re.search(r"\bto\s+([\w\s,\"]+?)(?=\s+using\b|\s+with\b|$)", body, flags=re.I | re.S)
                roles = [r.strip().strip('"') for r in rm.group(1).split(",")] if rm else ["public"]
                args = (table, name, cm.group(1) if cm else "all", roles, paren_after(body, r"\busing"),
                        paren_after(body, r"\bwith\s+check"), public_read, report, path)
                pending.append(("policy", table, name, path, lambda args=args: analyze_policy(*args)))
            elif kind == "function":
                end = re.compile(r"(\$\w*\$).*?\1[^;]*;", re.S).search(sql, m.end())
                seg = sql[m.start(): end.end()] if end else sql[m.start(): m.start() + 4000]
                if re.search(r"security\s+definer", seg, flags=re.I):
                    has_path = re.search(r"set\s+search_path", seg, flags=re.I)
                    report.add("function", "medium", norm_table(m.group(1)),
                               "SECURITY DEFINER 関数（RLSを素通りする）。APIから呼べる場合は中で本人確認しているか確認",
                               path + ("" if has_path else "。search_path も未固定"),
                               "可能なら security invoker にする。必要なら public 以外のスキーマに置き、search_path を固定する")
            elif kind == "view":
                vname = norm_table(m.group(1))
                if "." in vname:
                    continue
                if not re.search(r"security_invoker\s*=\s*(true|on)", m.group(2), flags=re.I):
                    pending.append(("view", vname, "", path, lambda vname=vname, path=path: report.add(
                        "view", "medium", vname, "ビューが作成者の権限で動く（RLSを素通りする）", path,
                        "create view ... with (security_invoker = true) にする")))
    for *_, emit in pending:
        emit()
    if dropped:
        report.note("あとの SQL で消されたため数えていない: " + ", ".join(dict.fromkeys(dropped)))
    for t, path in created.items():
        if not rls_state.get(t):
            report.add("rls-sql", "critical", t, "テーブルの RLS が有効化されていない（マイグレーション上）", path,
                       f"alter table public.{t} enable row level security; を追加し、必要なポリシーを作る")


# ---------------------------------------------------------------- Firebase

def scan_firebase_rules(path: str, text: str, report: Report) -> None:
    name = os.path.basename(path)
    if name.endswith(".rules"):
        clean = re.sub(r"//[^\n]*", "", text)
        for m in re.finditer(r"allow\s+([a-z ,]+?)\s*:\s*if\s+true\s*;", clean):
            report.add("firebase-rules", "critical", path, f"誰でも {m.group(1)} できるルール (if true)", "",
                       "request.auth != null && request.auth.uid == resource.data.uid のように本人に絞る")
        for m in re.finditer(r"allow\s+([a-z ,]+?)\s*;", clean):
            report.add("firebase-rules", "critical", path, f"条件なしで {m.group(1)} を許可している", "",
                       "allow には必ず if 条件を付ける")
        if re.search(r"request\.time\s*<\s*timestamp\.date", clean):
            report.add("firebase-rules", "high", path, "テストモードの期限つきルールのまま", "",
                       "期限が切れるまで誰でも読み書きできる。本番用のルールに書き換える")
        if re.search(r"if\s+request\.auth\s*!=\s*null\s*;", clean):
            report.add("firebase-rules", "medium", path, "ログインしていれば誰でも操作できるルールがある", "",
                       "request.auth.uid とデータの所有者を照合する")
    elif name in ("database.rules.json",) or name.endswith(".rules.json"):
        for key in (".read", ".write"):
            if re.search(r'"' + re.escape(key) + r'"\s*:\s*(true|"true")', text):
                report.add("firebase-rules", "critical", path, f"Realtime Database で {key} が true", "",
                           "auth.uid で本人のパスだけ許可する")


# ---------------------------------------------------------------- 入口

def scan_code(root: str, report: Report, public_read: set[str] | None = None,
              known_secret_values: dict[str, str] | None = None) -> None:
    public_read = {t.lower() for t in (public_read or set())}
    known_secret_values = {k: v for k, v in (known_secret_values or {}).items() if v}
    sql_files: list[tuple[str, str]] = []
    env_files: list[str] = []
    too_big: list[str] = []
    ignore = GitIgnore(root)
    scanned = 0
    for path, text in iter_files(root, too_big):
        scanned += 1
        rel = os.path.relpath(path, root)
        base = os.path.basename(path)
        is_env = base.startswith(".env")
        client = is_client_side(rel, text)
        env_sample = is_env and base.endswith(ENV_SAMPLE_EXT)
        only_secret = secret_only(base)
        if is_env and not env_sample:
            env_files.append(rel)
        if os.path.splitext(base)[1].lower() in KEY_EXT and ignore.ignores(rel):
            continue  # Git に入らない手元の鍵ファイルは、.env と同じく正常
        for m in PUBLIC_ENV_SECRET_RE.finditer("" if only_secret else text):
            # 環境変数として使われている箇所だけを見る（NAME= の定義、process.env.NAME など）
            before = text[max(0, m.start() - 20):m.start()]
            line_head = text[text.rfind("\n", 0, m.start()) + 1:m.start()].strip()
            defined = is_env and line_head in ("", "export") and text[m.end():m.end() + 3].lstrip().startswith("=")
            if not (defined or re.search(r"env\.$|env\[[\"']$", before)):
                continue
            report.add("public-env", "high", rel, f"公開される環境変数名に秘密情報らしき名前: {m.group(0)}", "",
                       "NEXT_PUBLIC_ などの接頭辞が付いた変数はブラウザに配られる。秘密はサーバー側の変数にする")
        if client and not only_secret and "SERVICE_ROLE" in text.upper() and not rel.endswith(".map"):
            report.add("client-service-role", "high", rel, "フロント側のファイルで service_role キーを参照している", "",
                       "service_role はサーバー（Route Handler / Edge Function）だけで使う")
        if base.endswith(".sql"):
            sql_files.append((rel, text))
        if base.endswith(".rules") or base.endswith(".rules.json"):
            scan_firebase_rules(rel, text, report)
        if is_env and not env_sample:
            continue  # .env に秘密があるのは正常。Git管理外かどうかは後で見る
        for label, value in known_secret_values.items():
            if value in text:
                sev = "critical" if client else "high"
                where = "フロントに配られるファイル" if client else "ソースコードに直書き"
                report.add("known-secret", sev, rel, f"{label} の値が{where}に含まれている", mask(value),
                           "コードから消してキーを再発行し、環境変数（サーバー側）から読む")
        for hit in find_secrets(text):
            if hit.name == "Private key" and base.lower().endswith((".md", ".mdx")) and not KEY_BODY_RE.search(text):
                continue  # 説明文の中の見出しだけで、鍵の本体がない
            sev = hit.severity
            if sev == "critical" and not client:
                sev = "high"  # サーバー側でも直書きは問題だが、フロント露出よりは一段下げる
            where = "（フロントに配られるファイル）" if client else "（ソースコード）"
            report.add("secret", sev, rel, f"{hit.name}{where}", mask(hit.value), hit.fix)
    if sql_files:
        scan_sql_files(sql_files, public_read, report)
    else:
        report.note("SQLファイルが見つからないため、RLSの静的検査は行っていません")
    exposed_env = [rel for rel in env_files if not ignore.ignores(rel)]
    if exposed_env:
        report.add("env-file", "medium", ", ".join(exposed_env[:5]), ".env ファイルが .gitignore で除外されていない可能性", "",
                   ".gitignore に .env* を追加し、すでにコミットしていればキーを再発行する")
    if too_big:
        report.note(f"大きすぎて見ていないファイル（{MAX_FILE // 1_000_000}MB 超）: {len(too_big)} 個: {', '.join(too_big[:5])}")
    report.note(f"静的検査: {scanned} ファイルを確認（node_modules などは除外）")
