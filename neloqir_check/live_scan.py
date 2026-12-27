"""公開中のURLの読み取り専用検査（書き込みは一切しない）。

必ず scope.json（対象ホストの一覧と、所有者の同意を得たことの確認）を要求し、
一覧にないホストには1リクエストも送らない。取得したデータの中身は保存せず、件数だけを記録する。
"""
from __future__ import annotations

import json
import re
import urllib.parse
from datetime import date

from .common import MAX_BODY, REDIRECT_CODES, HttpClient, Report, RequestLimit, mask, safe_url
from .secrets import find_public_keys, find_secrets

EXPOSED_PATHS = {
    "/.env": re.compile(r"^[A-Z0-9_]+\s*=", re.M),
    "/.env.local": re.compile(r"^[A-Z0-9_]+\s*=", re.M),
    "/.env.production": re.compile(r"^[A-Z0-9_]+\s*=", re.M),
    "/.git/HEAD": re.compile(r"^ref: refs/", re.M),
    "/.git/config": re.compile(r"\[core\]"),
}


MAX_SCRIPTS = 40
MAX_TABLES = 60


def load_scope(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        scope = json.load(f)
    if scope.get("owner_confirmed") is not True:
        raise SystemExit("中止: scope.json の owner_confirmed が true ではありません。"
                         "対象の所有者から書面で同意を得てから true にしてください")
    hosts = scope.get("allowed_hosts") or []
    if not hosts:
        raise SystemExit("中止: scope.json の allowed_hosts が空です")
    until = scope.get("valid_until")
    if until and date.fromisoformat(until) < date.today():
        raise SystemExit(f"中止: 同意の有効期限（{until}）が切れています")
    return scope


def scan_url(args) -> Report:
    scope = load_scope(args.scope)
    allowed = {h.lower() for h in scope["allowed_hosts"]}
    target = args.url
    host = (urllib.parse.urlsplit(target).hostname or "").lower()
    if host not in allowed:
        raise SystemExit(f"中止: {host} は scope.json の allowed_hosts に含まれていません")
    report = Report("neloqir-check", "url", safe_url(target))
    report.note(f"スコープ: {', '.join(sorted(allowed))}（同意: {scope.get('consent_document', '記載なし')}）")
    audit = (args.report + ".audit.jsonl") if args.report else None
    http = HttpClient(audit_path=audit, allowed_hosts=allowed, min_interval=args.interval,
                      max_requests=args.max_requests, timeout=15)
    try:
        inspect(args, http, target, report)
    except RequestLimit:
        report.not_inspected(safe_url(target), f"リクエスト数の上限（{args.max_requests}件）に達し、途中で止めた。残りは検査していない",
                             "", "--max-requests を増やしてやり直す")
    report.note(f"送信したリクエスト: {http.count} 件（作業ログ: {audit or '未保存'}）")
    return report


def inspect(args, http: HttpClient, target: str, report: Report) -> None:
    public_read = {t.strip().lower() for t in (args.public_read or "").split(",") if t.strip()}

    page = http.request("GET", target)
    if page.status == 0:
        raise SystemExit("中止: 対象に接続できませんでした")
    if page.status in REDIRECT_CODES:
        to = safe_url(urllib.parse.urljoin(target, page.headers.get("location", "")))
        report.not_inspected(safe_url(target), "別の場所へ転送され、ページの中身を検査できていない", f"HTTP {page.status} → {to}",
                             "所有者の同意があれば、転送先のホストを scope.json に足してやり直す")
    elif page.status >= 400:
        report.not_inspected(safe_url(target), f"ページを開けず（HTTP {page.status}）、中身を検査できていない")
    check_headers(target, page.headers, report)
    texts = [(target, page.text())]

    srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", page.text(), flags=re.I)
    if len(srcs) > MAX_SCRIPTS:
        report.note(f"JS は先頭の {MAX_SCRIPTS} 個だけを確認。残りの {len(srcs) - MAX_SCRIPTS} 個は見ていない")
    outside, failed = 0, 0
    for src in srcs[:MAX_SCRIPTS]:
        u = urllib.parse.urljoin(target, src)
        if not http.host_allowed(u):
            outside += 1
            continue
        r = http.request("GET", u)
        if r.status == 200:
            body = r.text()
            if len(r.body) >= MAX_BODY:
                report.note(f"{safe_url(u)}: 大きいため、先頭の {MAX_BODY // 1_000_000}MB だけを確認")
            texts.append((u, body))
            m = re.search(r"//# sourceMappingURL=([^\s]+)\s*$", body)
            if m and not m.group(1).startswith("data:"):
                mu = urllib.parse.urljoin(u, m.group(1))
                if http.host_allowed(mu) and http.request("HEAD", mu).status == 200:
                    report.add("sourcemap", "medium", safe_url(mu), "ソースマップが公開されている（元のソースコードが読める）", "",
                               "本番ビルドではソースマップを配信しない設定にする")
        else:
            failed += 1
    if outside:
        report.note(f"スコープ外のホストにある JS {outside} 個は見ていない")
    if failed:
        report.note(f"取得できなかった JS {failed} 個は見ていない")
    report.note(f"取得したJS: {len(texts) - 1} ファイル")

    joined = "\n".join(t for _, t in texts)
    for where, text in texts:
        for hit in find_secrets(text):
            report.add("secret", hit.severity, safe_url(where), f"{hit.name} が配信されている", mask(hit.value), hit.fix)

    for path, sig in EXPOSED_PATHS.items():
        u = urllib.parse.urljoin(target, path)
        r = http.request("GET", u)
        if r.status == 200 and sig.search(r.text()[:5000]):
            report.add("exposed-file", "critical", u, f"{path} がWebから取得できる", "中身は保存していません",
                       "ホスティングの公開ディレクトリから外し、含まれていたキーはすべて再発行する")

    keys = find_public_keys(joined)
    supa_urls = [args.supabase_url] if args.supabase_url else keys["supabase_urls"]
    anon = args.anon_key or (keys["anon_keys"] or keys["publishable_keys"] or [None])[0]
    for su in supa_urls:
        if not http.host_allowed(su):
            report.note(f"{su} がスコープ外のため、Supabase の検査は省略（scope.json に追加すれば検査する）")
            continue
        if not anon:
            report.note(f"{su}: anon / publishable キーが見つからないため省略")
            continue
        probe_supabase(http, su.rstrip("/"), anon, args.tables, public_read, report)
    for db in keys["firebase_dbs"]:
        if not http.host_allowed(db):
            report.note(f"{db} がスコープ外のため、Realtime Database の検査は省略")
            continue
        r = http.request("GET", db.rstrip("/") + "/.json?shallow=true")
        if r.status == 200 and r.text().strip() not in ("null", ""):
            report.add("firebase-rtdb", "critical", db, "Realtime Database を未ログインで読める", "最上位のキーのみ確認",
                       "ルールの .read を auth.uid で本人のパスに絞る")


# PostgREST は count=exact のとき、全件を返せば 200、一部だけ返せば 206 で答える
READ_OK = (200, 206)
# 列ごとの確認で使い切らないように、残しておくリクエスト数
RESERVED_REQUESTS = 10


def count_readable(http: HttpClient, base: str, headers: dict, table: str, select: str) -> tuple[int, int | None]:
    """1行だけ求めて、(HTTPの番号, 読める件数) を返す。読めなければ件数は None。"""
    r = http.request("GET", f"{base}/rest/v1/{urllib.parse.quote(table)}?select={urllib.parse.quote(select, safe='*')}&limit=1",
                     {**headers, "Prefer": "count=exact"})
    if r.status not in READ_OK:
        return r.status, None
    total = r.headers.get("content-range", "").rpartition("/")[2]
    if total.isdigit():
        return r.status, int(total)
    rows = r.json()
    return r.status, len(rows) if isinstance(rows, list) else 0


def probe_supabase(http: HttpClient, base: str, anon: str, tables_arg: str | None,
                   public_read: set[str], report: Report) -> None:
    h = {"apikey": anon}
    if anon.startswith("eyJ"):
        h["Authorization"] = f"Bearer {anon}"
    tables: list[str] = []
    columns: dict[str, list[str]] = {}
    spec_resp = http.request("GET", base + "/rest/v1/", {**h, "Accept": "application/openapi+json"})
    spec = spec_resp.json()
    if spec_resp.status == 200 and isinstance(spec, dict) and spec.get("definitions"):
        tables = list(spec["definitions"])
        columns = {t: list(d.get("properties") or {}) for t, d in spec["definitions"].items()}
        rpcs = [p[len("/rpc/"):] for p in (spec.get("paths") or {}) if p.startswith("/rpc/")]
        report.add("schema-exposed", "info", base, f"未ログインでテーブル一覧（{len(tables)}件）を取得できる",
                   "構造が分かるだけで、データの漏れではない")
        if rpcs:
            report.add("rpc-exposed", "medium", base, f"未ログインで呼べる可能性のある関数: {', '.join(rpcs[:15])}",
                       "SECURITY DEFINER の関数は特に中身を確認", "不要な関数は anon から execute 権限を外す")
    if tables_arg:
        tables = [t.strip() for t in tables_arg.split(",") if t.strip()]
    if not tables:
        report.note(f"{base}: テーブル一覧を取得できない。--tables で名前を指定すると検査できる")
        return
    targets = tables[:MAX_TABLES]
    if len(tables) > MAX_TABLES:
        report.note(f"{base}: テーブルは先頭の {MAX_TABLES} 個だけを確認。残りの {len(tables) - MAX_TABLES} 個は見ていない")
    unchecked: list[str] = []
    for i, t in enumerate(targets):
        status, n = count_readable(http, base, h, t, "*")
        readable: list[str] = []
        if n is None:
            # 全列が拒否されても、一部の列だけ読めることがある（列単位の権限）。列を1つずつ試す
            cols = columns.get(t) or []
            left = http.max_requests - http.count - (len(targets) - i - 1) - RESERVED_REQUESTS
            if status not in (401, 403) or not cols or len(cols) > left:
                unchecked.append(f"{t}（HTTP {status}）")
                continue
            for c in cols:
                _, cn = count_readable(http, base, h, t, c)
                if cn is not None:
                    readable.append(c)
                    n = max(n or 0, cn)
        if n:
            pub = t.lower() in public_read
            report.add("anon-read", "info" if pub else "high", t,
                       f"未ログインで {n} 件読める" + ("（公開テーブルとして指定済み）" if pub else ""),
                       "件数のみ確認し、中身は保存していません" + (f"（読める列: {', '.join(readable)}）" if readable else ""),
                       "" if pub else "RLS を有効にし、SELECT ポリシーを本人に絞る")
    if unchecked:
        report.note(f"{base}: 全列の読み取りが通らず、一部の列だけ読めるかは確認していない: {', '.join(unchecked)}")
    r = http.request("GET", base + "/storage/v1/bucket", h)
    if r.status == 200 and isinstance(r.json(), list) and r.json():
        report.add("storage-list", "medium", base, f"未ログインでバケット一覧（{len(r.json())}件）を取得できる", "",
                   "storage.buckets の SELECT ポリシーを見直す")


def check_headers(url: str, headers: dict, report: Report) -> None:
    missing = []
    if url.startswith("https://") and "strict-transport-security" not in headers:
        missing.append("Strict-Transport-Security")
    csp = headers.get("content-security-policy", "")
    if not csp:
        missing.append("Content-Security-Policy")
    if "x-content-type-options" not in headers:
        missing.append("X-Content-Type-Options")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        missing.append("X-Frame-Options（または CSP の frame-ancestors）")
    if missing:
        report.add("headers", "info", safe_url(url), "セキュリティヘッダーの不足: " + ", ".join(missing), "",
                   "ホスティングやフレームワークの設定でヘッダーを追加する")
