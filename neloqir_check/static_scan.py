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
from .secrets import PUBLIC_ENV_SECRET_RE, find_secrets

SKIP_DIRS = {"node_modules", ".git", ".turbo", ".vercel", "venv", ".venv", "__pycache__", "coverage",
             ".temp", ".dart_tool", "Pods", ".gradle", ".idea", ".vscode", "reports"}
TEXT_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".sql", ".rules", ".html", ".htm",
            ".vue", ".svelte", ".astro", ".dart", ".py", ".toml", ".yaml", ".yml", ".plist", ".xml",
            ".kt", ".swift", ".java", ".go", ".rb", ".php", ".txt", ".map"}
CLIENT_DIR_HINTS = (os.sep + ".next" + os.sep + "static", os.sep + "dist" + os.sep, os.sep + "build" + os.sep,
                    os.sep + "out" + os.sep, os.sep + "public" + os.sep)
MAX_FILE = 3_000_000


def iter_files(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        parts = set(rel.split(os.sep))
        # .next はフロントに配られる static だけを見る
        if ".next" in parts and "static" not in parts:
            dirnames[:] = [d for d in dirnames if d == "static"]
            if rel.split(os.sep)[-1] != ".next":
                continue
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            ext = os.path.splitext(name)[1].lower()
            if not (ext in TEXT_EXT or name.startswith(".env") or name.endswith(".rules")):
                continue
            try:
                if os.path.getsize(path) > MAX_FILE:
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


def gitignore_covers_env(root: str) -> bool:
    path = os.path.join(root, ".gitignore")
    if not os.path.exists(path):
        return False
    with open(path, encoding="utf-8", errors="ignore") as f:
        lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    return any(l in (".env", ".env*", "*.env", ".env.*", "/.env", "/.env*") for l in lines) or \
        (".env.local" in lines and ".env" in " ".join(lines))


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


def classify_expr(expr: str | None) -> str:
    if expr is None:
        return "none"
    e = re.sub(r"\s+", " ", expr.strip().lower())
    while e.startswith("(") and e.endswith(")"):
        e = e[1:-1].strip()
    if e == "true":
        return "true"
    if "auth.uid()" in e or "auth.jwt()" in e or "(select auth.uid())" in e:
        return "owner"
    if "auth.role()" in e or "'authenticated'" in e:
        return "any_logged_in"
    return "other"


def analyze_policy(table: str, name: str, cmd: str, roles: list[str], using: str | None,
                   check: str | None, public_read: set[str], report: Report, where: str) -> None:
    cmd = (cmd or "all").lower()
    roles = [r.lower() for r in (roles or ["public"])]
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
            report.add("policy", sev, label, f"{kind} が「ログインしていれば誰でも」(auth.role()) になっている",
                       where, "auth.uid() で本人に絞る")
        elif expr_kind == "other":
            report.add("policy", "medium", label, f"{kind} の条件に本人確認（auth.uid() / auth.jwt()）が含まれない",
                       where, "条件で他人のデータを除外できているか確認する")
    if cmd == "insert" and c == "none":
        report.add("policy", "high", label, "INSERT ポリシーに with check がない", where,
                   "with check (auth.uid() = user_id) を付けて、他人名義の行を作れないようにする")


def scan_sql_files(files: list[tuple[str, str]], public_read: set[str], report: Report) -> None:
    created: dict[str, str] = {}
    rls_state: dict[str, bool] = {}
    for path, raw in sorted(files):
        sql = strip_sql_comments(raw)
        for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([\w\".]+)", sql, flags=re.I):
            t = norm_table(m.group(1))
            if "." in t:
                continue  # public 以外のスキーマは対象外
            created.setdefault(t, path)
            rls_state.setdefault(t, False)
        for m in re.finditer(r"alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?([\w\".]+)\s+(enable|disable)\s+row\s+level\s+security",
                             sql, flags=re.I):
            t = norm_table(m.group(1))
            rls_state[t] = m.group(2).lower() == "enable"
            if m.group(2).lower() == "disable":
                report.add("rls-sql", "high", t, "マイグレーションで RLS を無効化している", path,
                           "RLSは有効のまま、必要な操作だけをポリシーで許可する")
        for m in re.finditer(r"create\s+policy\s+(?:\"([^\"]+)\"|(\S+))\s+on\s+([\w\".]+)(.*?);", sql, flags=re.I | re.S):
            name = m.group(1) or m.group(2)
            table = norm_table(m.group(3))
            body = m.group(4)
            cm = re.search(r"\bfor\s+(select|insert|update|delete|all)\b", body, flags=re.I)
            rm = re.search(r"\bto\s+([\w\s,\"]+?)(?=\s+using\b|\s+with\b|$)", body, flags=re.I | re.S)
            roles = [r.strip().strip('"') for r in rm.group(1).split(",")] if rm else ["public"]
            using = paren_after(body, r"\busing")
            check = paren_after(body, r"\bwith\s+check")
            analyze_policy(table, name, cm.group(1) if cm else "all", roles, using, check,
                           public_read, report, path)
        for m in re.finditer(r"create\s+(?:or\s+replace\s+)?function\s+([\w\".]+)", sql, flags=re.I):
            end = re.compile(r"(\$\w*\$).*?\1[^;]*;", re.S).search(sql, m.end())
            seg = sql[m.start(): end.end()] if end else sql[m.start(): m.start() + 4000]
            if re.search(r"security\s+definer", seg, flags=re.I):
                fname = norm_table(m.group(1))
                has_path = re.search(r"set\s+search_path", seg, flags=re.I)
                report.add("function", "medium", fname,
                           "SECURITY DEFINER 関数（RLSを素通りする）。APIから呼べる場合は中で本人確認しているか確認",
                           path + ("" if has_path else "。search_path も未固定"),
                           "可能なら security invoker にする。必要なら public 以外のスキーマに置き、search_path を固定する")
        for m in re.finditer(r"create\s+(?:or\s+replace\s+)?view\s+([\w\".]+)(.*?)\bas\b", sql, flags=re.I | re.S):
            vname = norm_table(m.group(1))
            if "." in vname:
                continue
            if not re.search(r"security_invoker\s*=\s*(true|on)", m.group(2), flags=re.I):
                report.add("view", "medium", vname,
                           "ビューが作成者の権限で動く（RLSを素通りする）", path,
                           "create view ... with (security_invoker = true) にする")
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
    scanned = 0
    for path, text in iter_files(root):
        scanned += 1
        rel = os.path.relpath(path, root)
        base = os.path.basename(path)
        is_env = base.startswith(".env")
        client = is_client_side(rel, text)
        if is_env and not base.endswith((".example", ".sample", ".template")):
            env_files.append(rel)
        for m in PUBLIC_ENV_SECRET_RE.finditer(text):
            # 環境変数として使われている箇所だけを見る（NAME= の定義、process.env.NAME など）
            before = text[max(0, m.start() - 20):m.start()]
            line_head = text[text.rfind("\n", 0, m.start()) + 1:m.start()].strip()
            defined = is_env and line_head in ("", "export") and text[m.end():m.end() + 3].lstrip().startswith("=")
            if not (defined or re.search(r"env\.$|env\[[\"']$", before)):
                continue
            report.add("public-env", "high", rel, f"公開される環境変数名に秘密情報らしき名前: {m.group(0)}", "",
                       "NEXT_PUBLIC_ などの接頭辞が付いた変数はブラウザに配られる。秘密はサーバー側の変数にする")
        if client and "SERVICE_ROLE" in text.upper() and not rel.endswith(".map"):
            report.add("client-service-role", "high", rel, "フロント側のファイルで service_role キーを参照している", "",
                       "service_role はサーバー（Route Handler / Edge Function）だけで使う")
        if base.endswith(".sql"):
            sql_files.append((rel, text))
        if base.endswith(".rules") or base.endswith(".rules.json"):
            scan_firebase_rules(rel, text, report)
        if is_env:
            continue  # .env に秘密があるのは正常。Git管理外かどうかは後で見る
        for label, value in known_secret_values.items():
            if value in text:
                sev = "critical" if client else "high"
                where = "フロントに配られるファイル" if client else "ソースコードに直書き"
                report.add("known-secret", sev, rel, f"{label} の値が{where}に含まれている", mask(value),
                           "コードから消してキーを再発行し、環境変数（サーバー側）から読む")
        for hit in find_secrets(text):
            sev = hit.severity
            if sev == "critical" and not client:
                sev = "high"  # サーバー側でも直書きは問題だが、フロント露出よりは一段下げる
            where = "（フロントに配られるファイル）" if client else "（ソースコード）"
            report.add("secret", sev, rel, f"{hit.name}{where}", mask(hit.value), hit.fix)
    if sql_files:
        scan_sql_files(sql_files, public_read, report)
    else:
        report.note("SQLファイルが見つからないため、RLSの静的検査は行っていません")
    if env_files and not gitignore_covers_env(root):
        report.add("env-file", "medium", ", ".join(env_files[:5]), ".env ファイルが .gitignore で除外されていない可能性", "",
                   ".gitignore に .env* を追加し、すでにコミットしていればキーを再発行する")
    report.note(f"静的検査: {scanned} ファイルを確認（node_modules などは除外）")
