"""依存なしで動くテスト。  python3 tests/run_tests.py"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from neloqir_check import lab as labmod  # noqa: E402
from neloqir_check.common import HttpClient, Report  # noqa: E402
from neloqir_check.static_scan import scan_code  # noqa: E402
import mock_supabase as mock  # noqa: E402

FAILS = []


def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def checks_of(report):
    return {f.check for f in report.findings if f.severity != "info"}


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def make_vuln_project(d, service_key):
    write(f"{d}/src/app/page.tsx", "'use client'\nconst k = process.env.SUPABASE_SERVICE_ROLE_KEY\n"
          f"const hard = '{service_key}'\n")
    write(f"{d}/src/lib/ai.ts", "export const key = 'sk-proj-" + "A1b2C3d4" * 6 + "'\n")
    write(f"{d}/.env.local", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=abc\n")
    write(f"{d}/supabase/migrations/20260101000000_init.sql", """
create table public.todos (id uuid primary key default gen_random_uuid(), user_id uuid, title text not null);
create table notes (id uuid primary key);
alter table notes enable row level security;
create policy "all access" on public.notes for all using (true) with check (true);
create policy "read todos" on todos for select to authenticated using (auth.role() = 'authenticated');
create policy "insert todos" on todos for insert to authenticated;
-- コメント内の create table ghost は無視されるべき
create or replace function public.make_admin(uid uuid) returns void language plpgsql as $$
begin update profiles set role = 'admin' where id = uid; end; $$ security definer;
create view public.todo_stats as select count(*) from todos;
""")
    write(f"{d}/supabase/migrations/20260102000000_fix.sql",
          "alter table public.notes disable row level security;\n")
    write(f"{d}/firestore.rules", "rules_version = '2';\nservice cloud.firestore {\n match /{d=**} {\n"
          "  allow read, write: if true;\n }\n}\n")
    write(f"{d}/node_modules/pkg/index.js", "const s = 'sk-proj-" + "Z" * 48 + "'\n")


def make_safe_project(d):
    write(f"{d}/.gitignore", "node_modules\n.env*\n")
    write(f"{d}/.env.local", "SUPABASE_SERVICE_ROLE_KEY=secret-on-server\n")
    write(f"{d}/src/app/page.tsx", "'use client'\nconst url = process.env.NEXT_PUBLIC_SUPABASE_URL\n")
    write(f"{d}/supabase/migrations/20260101000000_init.sql", """
create table public.todos (id uuid primary key default gen_random_uuid(), user_id uuid references auth.users not null, title text not null);
alter table public.todos enable row level security;
create policy "own select" on public.todos for select to authenticated using ((select auth.uid()) = user_id);
create policy "own insert" on public.todos for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "own update" on public.todos for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "own delete" on public.todos for delete to authenticated using (auth.uid() = user_id);
""")


def test_static():
    print("[static] 脆弱なプロジェクト")
    with tempfile.TemporaryDirectory() as d:
        make_vuln_project(d, mock.SERVICE)
        r = Report("t", "code", d)
        scan_code(d, r, known_secret_values={"service_role キー": mock.SERVICE})
        titles = " | ".join(f"{f.check}:{f.target}:{f.title}" for f in r.findings)
        crit_targets = {f.target for f in r.findings if f.severity == "critical"}
        check("todos" in crit_targets, "RLS未設定のtodosを緊急で検出")
        check(any(f.check == "rls-sql" and f.target == "notes" and f.severity == "critical" for f in r.findings),
              "あとから無効化されたnotesを緊急で検出")
        check(any(f.check == "policy" and "notes" in f.target and f.severity == "high" for f in r.findings),
              "using(true)の書き込みポリシーを高で検出")
        check(any("auth.role()" in f.title for f in r.findings), "auth.role()だけのポリシーを検出")
        check(any("with check がない" in f.title for f in r.findings), "INSERTのwith check漏れを検出")
        check(any(f.check == "function" and "make_admin" in f.target for f in r.findings),
              "$$ の後ろに書かれた SECURITY DEFINER を検出")
        check(any(f.check == "view" for f in r.findings), "security_invokerなしのビューを検出")
        check("ghost" not in titles, "コメント内のSQLは無視")
        check(any(f.check == "firebase-rules" and f.severity == "critical" for f in r.findings), "Firestoreのif trueを検出")
        check(any(f.check == "public-env" for f in r.findings), "NEXT_PUBLIC_の秘密変数名を検出")
        check(any(f.check == "client-service-role" for f in r.findings), "use clientでのservice_role参照を検出")
        check(any(f.check == "known-secret" and f.severity == "critical" for f in r.findings), "service_roleの値のフロント混入を検出")
        check(any(f.check == "secret" and "OpenAI" in f.title for f in r.findings), "OpenAIキーを検出")
        check(not any("node_modules" in f.target for f in r.findings), "node_modulesは除外")
        check(any(f.check == "env-file" for f in r.findings), ".gitignore未設定の.envを検出")
        check(all(mock.SERVICE not in (f.detail + f.title) for f in r.findings), "レポートに秘密の生値を出さない")
    print("[static] 安全なプロジェクト")
    with tempfile.TemporaryDirectory() as d:
        make_safe_project(d)
        r = Report("t", "code", d)
        scan_code(d, r)
        bad = [f for f in r.findings if f.severity in ("critical", "high", "medium")]
        check(not bad, "誤検知なし" + ("" if not bad else ": " + "; ".join(f.title for f in bad)))


def lab_args(port, project_dir, **kw):
    a = argparse.Namespace(project_dir=project_dir, report=None, public_read=None, admin_only=None,
                           public_bucket=None, url=f"http://127.0.0.1:{port}", anon_key=mock.ANON,
                           service_key=mock.SERVICE, db_url=None, keep=False, allow_remote=False)
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_lab():
    labmod.run_sql_json = lambda *a, **k: None  # DBなし環境
    for mode in ("vulnerable", "secure"):
        print(f"[lab] モックSupabase: {mode}")
        srv, state = mock.start(mode)
        with tempfile.TemporaryDirectory() as d:
            make_safe_project(d)
            r = labmod.run_lab(lab_args(srv.server_port, d))
        srv.shutdown()
        got = checks_of(r)
        if mode == "vulnerable":
            for c in ("anon-read", "anon-write", "b-read-a", "b-update-a", "b-delete-a", "impersonation-insert",
                      "privilege-escalation", "storage-anon-read", "storage-b-read", "storage-anon-list",
                      "storage-anon-upload", "storage-b-overwrite", "storage-b-delete"):
                check(c in got, f"{c} を検出")
        else:
            check(not got, "安全な設定では問題なし" + ("" if not got else f": {sorted(got)}"))
        check(not state.users, "テストユーザーを後片付け")
        leftovers = [r_ for r_ in state.tables["todos"] if "neloqir" in str(r_.get("title"))]
        check(not leftovers, "テスト行を後片付け")
        check(not state.objects, "テストファイルを後片付け")

    print("[lab] 公開テーブル指定")
    srv, _ = mock.start("vulnerable")
    with tempfile.TemporaryDirectory() as d:
        make_safe_project(d)
        r = labmod.run_lab(lab_args(srv.server_port, d, public_read="todos,profiles"))
    srv.shutdown()
    reads = [f for f in r.findings if f.check in ("anon-read", "b-read-a")]
    check(reads and all(f.severity == "info" for f in reads), "公開テーブルの読み取りは情報扱い")
    check(any(f.check == "b-delete-a" for f in r.findings), "公開テーブルでも削除は問題として残る")

    print("[lab] リモート拒否")
    try:
        labmod.run_lab(lab_args(1, ".", url="https://abcd.supabase.co"))
        check(False, "リモートURLを拒否")
    except SystemExit:
        check(True, "リモートURLを拒否")


def test_db_analysis():
    print("[lab] 検査1（DB結果の解析）")
    data = {
        labmod.SQL_TABLES: [{"name": "todos", "kind": "r", "rls": False, "options": ""},
                            {"name": "notes", "kind": "r", "rls": True, "options": ""},
                            {"name": "v1", "kind": "v", "rls": False, "options": ""},
                            {"name": "v2", "kind": "v", "rls": False, "options": "security_invoker=true"}],
        labmod.SQL_POLICIES: [{"schemaname": "public", "tablename": "notes", "policyname": "p", "cmd": "UPDATE",
                               "roles": ["authenticated"], "qual": "true", "with_check": None},
                              {"schemaname": "storage", "tablename": "objects", "policyname": "s", "cmd": "SELECT",
                               "roles": ["public"], "qual": "(bucket_id = 'docs'::text)", "with_check": None}],
        labmod.SQL_FUNCS: [{"name": "f", "fixed_path": False}],
    }
    orig = labmod.run_sql_json
    labmod.run_sql_json = lambda sql, *a: data.get(sql)
    r = Report("t", "lab", ".")
    labmod.Lab(None, r, set(), set(), set()).check_db(None, ".")
    labmod.run_sql_json = orig
    check(any(f.check == "rls" and f.target == "todos" and f.severity == "critical" for f in r.findings), "RLS無効を緊急で検出")
    check(any(f.check == "policy" and f.severity == "high" for f in r.findings), "UPDATE using(true)を高で検出")
    check(any(f.check == "policy" and "storage.objects" in f.target for f in r.findings), "Storageのポリシーも確認")
    check(any(f.target == "v1" for f in r.findings) and not any(f.target == "v2" for f in r.findings),
          "security_invokerのないビューだけ検出")
    check(any(f.check == "function" for f in r.findings), "SECURITY DEFINER関数を検出")


def test_url():
    print("[url] スコープと公開ファイル")
    from neloqir_check import live_scan
    with tempfile.TemporaryDirectory() as site:
        write(f"{site}/index.html", '<html><script src="/app.js"></script></html>')
        write(f"{site}/app.js", f"const k='{mock.SERVICE}'\n//# sourceMappingURL=app.js.map\n")
        write(f"{site}/app.js.map", "{}")
        write(f"{site}/.env", "SUPABASE_SERVICE_ROLE_KEY=x\n")

        class Q(SimpleHTTPRequestHandler):
            def __init__(self, *a, **k):
                super().__init__(*a, directory=site, **k)

            def log_message(self, *a):
                pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Q)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        scope = os.path.join(site, "..", "scope-test.json")
        with open(scope, "w") as f:
            json.dump({"owner_confirmed": True, "allowed_hosts": ["127.0.0.1"], "consent_document": "test"}, f)
        a = argparse.Namespace(url=f"http://127.0.0.1:{srv.server_port}/", scope=scope, report=None, public_read=None,
                               tables=None, supabase_url=None, anon_key=None, interval=0.0, max_requests=100)
        r = live_scan.scan_url(a)
        got = {f.check for f in r.findings}
        check("secret" in got, "配信JS内のservice_roleキーを検出")
        check("exposed-file" in got, "公開された.envを検出")
        check("sourcemap" in got, "公開ソースマップを検出")
        a.url = "http://localhost:%d/" % srv.server_port
        try:
            live_scan.scan_url(a)
            check(False, "スコープ外ホストを拒否")
        except SystemExit:
            check(True, "スコープ外ホストを拒否")
        with open(scope, "w") as f:
            json.dump({"owner_confirmed": False, "allowed_hosts": ["127.0.0.1"]}, f)
        try:
            live_scan.scan_url(a)
            check(False, "同意未確認のscopeを拒否")
        except SystemExit:
            check(True, "同意未確認のscopeを拒否")
        srv.shutdown()
        os.remove(scope)
    print("[http] スコープ外への送信を止める")
    h = HttpClient(allowed_hosts={"example.com"})
    try:
        h.request("GET", "http://127.0.0.1:9/")
        check(False, "HttpClientがスコープ外を拒否")
    except PermissionError:
        check(True, "HttpClientがスコープ外を拒否")


def test_url_supabase():
    print("[url] Supabase の表を未ログインで読めるか")
    from neloqir_check import live_scan

    def probe(rows, tables="todos,profiles", max_requests=100, **state_kw):
        srv, state = mock.start("vulnerable")
        state.tables["profiles"] = [{"id": f"p{i}", "role": "user", "display_name": "x"} for i in range(rows)]
        for k, v in state_kw.items():
            setattr(state, k, v)
        r = Report("t", "url", "")
        http = HttpClient(allowed_hosts={"127.0.0.1"}, max_requests=max_requests)
        live_scan.probe_supabase(http, f"http://127.0.0.1:{srv.server_port}", mock.ANON, tables, set(), r)
        srv.shutdown()
        return r, [f for f in r.findings if f.check == "anon-read" and f.target == "profiles"]

    limited = {"profiles": {"id", "display_name"}}
    _, hit = probe(1)
    check(len(hit) == 1 and hit[0].severity == "high" and "1 件" in hit[0].title, "1件読める表を検出（200）")
    _, hit = probe(3)
    check(len(hit) == 1 and hit[0].severity == "high" and "3 件" in hit[0].title, "2件以上読める表を検出（206）")
    r, hit = probe(0)
    check(not hit and not any(f.check == "anon-read" for f in r.findings), "0件の表は検出しない")
    _, hit = probe(3, tables=None, hide_spec=False, anon_cols=limited)
    check(len(hit) == 1 and "3 件" in hit[0].title and "読める列: id, display_name）" in hit[0].detail,
          "一部の列だけ読める表を、列名つきで検出")
    r, hit = probe(3, tables=None, hide_spec=False, anon_cols={"profiles": set()})
    check(not hit and not any("確認していない" in n for n in r.notes), "どの列も読めない表は検出しない")
    r, hit = probe(3, anon_cols=limited)
    check(not hit and any("確認していない" in n and "profiles" in n for n in r.notes),
          "列名が分からず確認できない表は、メモに出す")
    r, hit = probe(3, tables=None, max_requests=14, hide_spec=False, anon_cols=limited)
    check(not hit and any("確認していない" in n and "profiles" in n for n in r.notes),
          "回数の残りが足りないときは列ごとに試さず、メモに出す")


def test_redirect():
    print("[http] リダイレクト先もスコープで確認する")
    from http.server import BaseHTTPRequestHandler
    hits = {"outside": 0, "auth_seen": None}

    class Outside(BaseHTTPRequestHandler):
        def do_GET(self):
            hits["outside"] += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"outside")

        def log_message(self, *a):
            pass
    out = ThreadingHTTPServer(("127.0.0.1", 0), Outside)
    threading.Thread(target=out.serve_forever, daemon=True).start()

    class Inside(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/out":      # スコープ外（localhost は 127.0.0.1 と別のホスト名）へ転送
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{out.server_port}/hit")
                self.end_headers()
            elif self.path == "/in":     # スコープ内での転送
                self.send_response(302)
                self.send_header("Location", "/ok")
                self.end_headers()
            elif self.path == "/loop":
                self.send_response(302)
                self.send_header("Location", "/loop")
                self.end_headers()
            else:
                hits["auth_seen"] = self.headers.get("apikey")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"inside")

        def log_message(self, *a):
            pass
    ins = ThreadingHTTPServer(("127.0.0.1", 0), Inside)
    threading.Thread(target=ins.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{ins.server_port}"

    h = HttpClient(allowed_hosts={"127.0.0.1"})
    r = h.request("GET", base + "/out", {"apikey": "k"})
    check(r.status == 302 and hits["outside"] == 0, "スコープ外への転送は追わない")
    r = h.request("GET", base + "/in", {"apikey": "k"})
    check(r.status == 200 and r.body == b"inside" and hits["auth_seen"] == "k", "スコープ内の転送は追う")
    before = h.count
    r = h.request("GET", base + "/loop")
    check(r.status == 302 and h.count - before == 6, "転送の繰り返しは5回で止め、回数も数える")
    h2 = HttpClient()  # スコープ指定なし（lab）でも、別ホストへはキーを持ち越さない
    hits["outside"] = 0
    r = h2.request("GET", base + "/out", {"apikey": "k"})
    check(r.status == 200 and hits["outside"] == 1, "スコープ指定なしなら転送を追う")
    out.shutdown()
    ins.shutdown()


if __name__ == "__main__":
    test_static()
    test_db_analysis()
    test_lab()
    test_url()
    test_url_supabase()
    test_redirect()
    print(f"\n{'全テスト成功' if not FAILS else str(len(FAILS)) + ' 件失敗'}")
    sys.exit(1 if FAILS else 0)
