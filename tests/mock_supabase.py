"""テスト用の簡易Supabase（PostgREST / Auth / Storage のごく一部を真似る）。

mode="vulnerable" ではRLSなし、mode="secure" では本人のデータだけ操作できる。
"""
from __future__ import annotations

import base64
import json
import threading
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def fake_jwt(role: str) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc({'role': role, 'iss': 'supabase-demo'})}.c2lnbmF0dXJlLWZha2UtMTIzNDU2"


ANON = fake_jwt("anon")
SERVICE = fake_jwt("service_role")

SPEC = {"definitions": {
    "profiles": {"required": ["id"], "properties": {
        "id": {"format": "uuid", "type": "string", "description": "Note:\nThis is a Primary Key.<pk/>"},
        "role": {"format": "text", "type": "string", "default": "user"},
        "display_name": {"format": "text", "type": "string"}}},
    "todos": {"required": ["id", "title"], "properties": {
        "id": {"format": "uuid", "type": "string", "default": "gen_random_uuid()",
               "description": "Note:\nThis is a Primary Key.<pk/>"},
        "user_id": {"format": "uuid", "type": "string",
                    "description": "Note:\nThis is a Foreign Key to `profiles.id`.<fk table='profiles' column='id'/>"},
        "title": {"format": "text", "type": "string"},
        "done": {"format": "boolean", "type": "boolean", "default": False}}},
}}
OWNER = {"profiles": "id", "todos": "user_id"}


class State:
    def __init__(self, mode):
        self.mode = mode
        self.users = {}       # email -> {id, password}
        self.tables = {"profiles": [], "todos": []}
        self.objects = {}     # (bucket, path) -> owner uid
        self.hide_spec = True  # 未ログインにはテーブル一覧を見せない
        self.anon_cols = {}    # table -> 未ログインで読める列（列単位の権限）。なければ全列
        self.lock = threading.Lock()


def make_handler(state: State):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def who(self):
            auth = self.headers.get("Authorization", "").replace("Bearer ", "")
            key = self.headers.get("apikey", "")
            if auth == SERVICE or (not auth and key == SERVICE):
                return ("service", None)
            if auth.startswith("tok-"):
                return ("user", auth[4:])
            return ("anon", None)

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""

        def send(self, status, obj=None, headers=None):
            data = b"" if obj is None else json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def can(self, table, row, role, uid):
            if role == "service" or state.mode == "vulnerable":
                return True
            return role == "user" and row.get(OWNER[table]) == uid

        def handle_any(self, method):
            u = urllib.parse.urlsplit(self.path)
            path, qs = u.path, urllib.parse.parse_qsl(u.query)
            role, uid = self.who()
            with state.lock:
                if path == "/rest/v1/" and method == "GET":
                    return self.send(200, SPEC) if role == "service" or not state.hide_spec \
                        else self.send(401, {"message": "no"})
                if path.startswith("/auth/v1/"):
                    return self.auth(method, path, role)
                if path.startswith("/rest/v1/"):
                    return self.rest(method, path[len("/rest/v1/"):], qs, role, uid)
                if path.startswith("/storage/v1/"):
                    return self.storage(method, path[len("/storage/v1/"):], role, uid)
            self.send(404, {"message": "not found"})

        def auth(self, method, path, role):
            if path == "/auth/v1/admin/users" and method == "POST" and role == "service":
                j = json.loads(self.body())
                uid = str(uuid.uuid4())
                state.users[j["email"]] = {"id": uid, "password": j["password"]}
                state.tables["profiles"].append({"id": uid, "role": "user", "display_name": None})  # トリガー相当
                return self.send(200, {"id": uid})
            if path.startswith("/auth/v1/token"):
                j = json.loads(self.body())
                usr = state.users.get(j["email"])
                if not usr or usr["password"] != j["password"]:
                    return self.send(400, {"error": "invalid"})
                return self.send(200, {"access_token": "tok-" + usr["id"], "user": {"id": usr["id"]}})
            if path.startswith("/auth/v1/admin/users/") and method == "DELETE" and role == "service":
                uid = path.rsplit("/", 1)[-1]
                state.users = {e: v for e, v in state.users.items() if v["id"] != uid}
                return self.send(200, {})
            return self.send(403, {"message": "forbidden"})

        def rest(self, method, table, qs, role, uid):
            if table not in state.tables:
                return self.send(404, {"message": "no table"})
            rows = state.tables[table]
            filters = [(k, v[3:]) for k, v in qs if v.startswith("eq.")]
            match = lambda r: all(str(r.get(k)) == v for k, v in filters)
            prefer = self.headers.get("Prefer", "")
            rep = "return=representation" in prefer
            if method == "GET":
                want = dict(qs).get("select", "*").split(",")
                allowed = state.anon_cols.get(table) if role == "anon" else None
                if allowed is not None and not set(want) <= allowed:
                    return self.send(401, {"code": "42501", "message": "permission denied"})
                vis = [r for r in rows if match(r) and self.can(table, r, role, uid)]
                lim = dict(qs).get("limit")
                out = vis[: int(lim)] if lim else vis
                if want != ["*"]:
                    out = [{c: r.get(c) for c in want} for r in out]
                if "count=exact" not in prefer:
                    return self.send(200, out)
                # PostgREST と同じく、件数を求められて一部だけ返すときは 206
                span = f"0-{len(out) - 1}" if out else "*"
                return self.send(206 if len(out) < len(vis) else 200, out, {"Content-Range": f"{span}/{len(vis)}"})
            if method == "POST":
                new = json.loads(self.body())
                new = dict(new)
                if table == "todos":
                    new.setdefault("id", str(uuid.uuid4()))
                    new.setdefault("done", False)
                    if not new.get("title"):
                        return self.send(400, {"code": "23502", "message": "null title"})
                if table == "profiles":
                    new.setdefault("role", "user")
                # PostgreSQL と同じく、RLS の with check が一意制約より先に評価される
                if not self.can(table, new, role, uid):
                    return self.send(403 if role == "user" else 401, {"code": "42501", "message": "RLS"})
                if table == "profiles" and any(r["id"] == new.get("id") for r in rows):
                    return self.send(409, {"code": "23505", "message": "dup"})
                rows.append(new)
                return self.send(201, [new] if rep else None)
            if method == "PATCH":
                ch = json.loads(self.body())
                hit = [r for r in rows if match(r) and self.can(table, r, role, uid)]
                if state.mode == "secure" and role == "user" and "role" in ch:
                    return self.send(403, {"code": "42501", "message": "role locked"})
                for r in hit:
                    r.update(ch)
                return self.send(200, hit if rep else None)
            if method == "DELETE":
                hit = [r for r in rows if match(r) and self.can(table, r, role, uid)]
                state.tables[table] = [r for r in rows if r not in hit]
                return self.send(200, hit if rep else None)
            self.send(405, {})

        def storage(self, method, sub, role, uid):
            def owner_ok(path):
                return role == "service" or state.mode == "vulnerable" or (role == "user" and path.startswith(uid + "/"))
            if sub == "bucket" and method == "GET":
                return self.send(200, [{"id": "images", "name": "images", "public": False}]) if role == "service" \
                    else self.send(200, [])
            if sub.startswith("object/list/"):
                bucket = sub.split("/")[2]
                prefix = json.loads(self.body()).get("prefix", "")
                items = [{"name": p.split("/")[-1]} for (b, p) in state.objects if b == bucket and p.startswith(prefix)
                         and (role == "service" or state.mode == "vulnerable")]
                return self.send(200, items)
            if sub.startswith("object/authenticated/"):
                _, _, bucket, path = sub.split("/", 3)
                path = urllib.parse.unquote(path)
                if (bucket, path) in state.objects and owner_ok(path):
                    return self.send(200, {"ok": True})
                return self.send(400, {"error": "not found"})
            if sub.startswith("object/"):
                parts = sub.split("/", 2)
                bucket = parts[1]
                if method == "DELETE":
                    prefixes = json.loads(self.body()).get("prefixes", [])
                    done = [p for p in prefixes if (bucket, p) in state.objects and owner_ok(p)]
                    for p in done:
                        del state.objects[(bucket, p)]
                    return self.send(200, [{"name": p} for p in done])
                path = urllib.parse.unquote(parts[2])
                self.body()
                if method == "POST":
                    if role == "anon" and state.mode == "secure":
                        return self.send(403, {"error": "RLS"})
                    if not owner_ok(path) and not (role == "anon" and state.mode == "vulnerable"):
                        return self.send(403, {"error": "RLS"})
                    state.objects[(bucket, path)] = uid
                    return self.send(200, {"Key": f"{bucket}/{path}"})
                if method == "PUT":
                    if (bucket, path) in state.objects and owner_ok(path):
                        return self.send(200, {"Key": f"{bucket}/{path}"})
                    return self.send(403, {"error": "RLS"})
            self.send(404, {})

        def do_GET(self): self.handle_any("GET")
        def do_POST(self): self.handle_any("POST")
        def do_PATCH(self): self.handle_any("PATCH")
        def do_DELETE(self): self.handle_any("DELETE")
        def do_PUT(self): self.handle_any("PUT")
        def do_HEAD(self): self.handle_any("GET")
    return H


def start(mode: str):
    state = State(mode)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, state
