"""共通部品: 検出結果、レポート出力、HTTP（作業ログ・レート制限つき）、伏せ字。

外部ライブラリは使わない（標準ライブラリのみ）。依存を増やさないこと自体が
供給網攻撃への対策になる。
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

SEVERITIES = ["critical", "high", "medium", "info"]
SEVERITY_JA = {"critical": "緊急", "high": "高", "medium": "要確認", "info": "情報"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def mask(value: str, keep_head: int = 6, keep_tail: int = 4) -> str:
    """秘密情報を伏せ字にする。レポートやログに生の値を残さない。"""
    if value is None:
        return ""
    value = str(value)
    if len(value) <= keep_head + keep_tail + 3:
        return value[:2] + "***"
    return f"{value[:keep_head]}…{value[-keep_tail:]}"


# 作業ログに値を残してよいクエリ（検査のために自分で付けるもの）。ほかの値は伏せる
SAFE_QUERY_KEYS = {"select", "limit", "order", "shallow", "grant_type"}


def safe_url(url: str) -> str:
    """URLに入ったキー・トークン・パスワードを、レポートやログに残さない形にする。"""
    parts = urllib.parse.urlsplit(url)
    out = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"
    if parts.query:
        pairs = []
        for item in parts.query.split("&"):
            k, eq, v = item.partition("=")
            if not eq:
                pairs.append("***")
            else:
                pairs.append(item if k in SAFE_QUERY_KEYS or v.startswith("eq.") else f"{k}=***")
        out += "?" + "&".join(pairs)[:200]
    return out


class RequestLimit(RuntimeError):
    """送ってよい回数の上限に達した。"""


@dataclass
class Finding:
    check: str          # 検査の種類（例: rls, anon-read, b-delete-a）
    severity: str       # critical / high / medium / info
    target: str         # テーブル名、ファイル名、URLなど
    title: str          # 一行の要約（日本語）
    detail: str = ""    # 補足、再現の手がかり
    fix: str = ""       # 直し方のヒント


@dataclass
class Report:
    tool: str
    mode: str
    target: str
    started_at: str = field(default_factory=now_iso)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, *args, **kwargs) -> Finding:
        f = Finding(*args, **kwargs)
        self.findings.append(f)
        return f

    def note(self, text: str) -> None:
        self.notes.append(text)

    def not_inspected(self, target: str, title: str, detail: str = "", fix: str = "") -> None:
        """検査できなかったことを「問題なし」に見せないための項目。"""
        self.add("not-inspected", "medium", target, title, detail, fix)

    def counts(self) -> dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: SEVERITIES.index(f.severity))

    def to_json(self) -> str:
        data = {
            "tool": self.tool,
            "mode": self.mode,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": now_iso(),
            "counts": self.counts(),
            "findings": [asdict(f) for f in self.sorted_findings()],
            "notes": self.notes,
        }
        return json.dumps(data, ensure_ascii=False, indent=2)

    def to_markdown(self) -> str:
        c = self.counts()
        lines = [
            f"# 検査レポート（{self.mode}）",
            "",
            f"- 対象: `{self.target}`",
            f"- 開始: {self.started_at}",
            f"- 件数: 緊急 {c['critical']} / 高 {c['high']} / 要確認 {c['medium']} / 情報 {c['info']}",
            "",
            "> 自動検査の結果です。記事やレポートに載せる前に、必ず手で再現してください。",
            "> 問題が見つからなかったことは、安全であることの保証ではありません。",
            "",
        ]
        if not self.findings:
            lines.append("検出なし。")
        for i, f in enumerate(self.sorted_findings(), 1):
            lines += [
                f"## {i}. [{SEVERITY_JA[f.severity]}] {f.title}",
                "",
                f"- 検査: `{f.check}`",
                f"- 対象: `{f.target}`",
            ]
            if f.detail:
                lines.append(f"- 詳細: {f.detail}")
            if f.fix:
                lines.append(f"- 直し方: {f.fix}")
            lines.append("")
        if self.notes:
            lines += ["## メモ", ""] + [f"- {n}" for n in self.notes] + [""]
        return "\n".join(lines)

    def write(self, out_prefix: str | None) -> None:
        if not out_prefix:
            return
        d = os.path.dirname(out_prefix)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(out_prefix + ".json", "w", encoding="utf-8") as f:
            f.write(self.to_json())
        with open(out_prefix + ".md", "w", encoding="utf-8") as f:
            f.write(self.to_markdown())

    def print_summary(self) -> None:
        c = self.counts()
        print(f"\n== {self.mode}: {self.target}")
        print(f"   緊急 {c['critical']} / 高 {c['high']} / 要確認 {c['medium']} / 情報 {c['info']}")
        for f in self.sorted_findings():
            print(f"   [{SEVERITY_JA[f.severity]}] {f.target}: {f.title}")
        for n in self.notes:
            print(f"   * {n}")


@dataclass
class Response:
    status: int
    headers: dict
    body: bytes

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8") or "null")
        except (ValueError, UnicodeDecodeError):
            return None

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """リダイレクトを自動で追わない（転送先のホストを1回ごとに確認するため）。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
REDIRECT_CODES = (301, 302, 303, 307, 308)
MAX_REDIRECTS = 5
MAX_BODY = 5_000_000
# 別のホストへ転送されるときに持ち越さないヘッダー（キーやトークンを渡さない）
CREDENTIAL_HEADERS = ("authorization", "apikey", "cookie")


class HttpClient:
    """作業ログとレート制限つきのHTTPクライアント。

    - allowed_hosts が指定されていれば、それ以外のホストへのリクエストを拒否する
    - リダイレクトは自動では追わず、転送先も毎回 allowed_hosts で確認する。
      スコープ外への転送は追わずに、その 3xx の応答をそのまま返す
    - 各リクエストの「いつ・何を・結果」を JSONL で記録する（本文は記録しない）
    - リクエスト間隔の下限と総数の上限で、相手のサーバーに負荷をかけない
    """

    def __init__(self, audit_path: str | None = None, allowed_hosts: set[str] | None = None,
                 min_interval: float = 0.0, max_requests: int = 2000, timeout: float = 15.0):
        self.audit_path = audit_path
        self.allowed_hosts = {h.lower() for h in allowed_hosts} if allowed_hosts is not None else None
        self.min_interval = min_interval
        self.max_requests = max_requests
        self.timeout = timeout
        self.count = 0
        self._last = 0.0
        if audit_path:
            d = os.path.dirname(audit_path)
            if d:
                os.makedirs(d, exist_ok=True)

    def host_allowed(self, url: str) -> bool:
        if self.allowed_hosts is None:
            return True
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        return host in self.allowed_hosts

    def _audit(self, method: str, url: str, status, note: str = "") -> None:
        if not self.audit_path:
            return
        with open(self.audit_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": now_iso(), "method": method, "url": safe_url(url),
                                "status": status, "note": note}, ensure_ascii=False) + "\n")

    def request(self, method: str, url: str, headers: dict | None = None,
                body: bytes | dict | list | None = None) -> Response:
        if not self.host_allowed(url):
            self._audit(method, url, "blocked", "scope外のため送信しない")
            raise PermissionError(f"スコープ外のホストには送信しません: {urllib.parse.urlsplit(url).hostname}")
        headers = dict(headers or {})
        data = None
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            data = body
        headers.setdefault("User-Agent", "neloqir-check/0.1 (owner-authorized test)")
        resp = self._send(method, url, headers, data)
        for _ in range(MAX_REDIRECTS):
            loc = resp.headers.get("location")
            if resp.status not in REDIRECT_CODES or not loc:
                break
            nxt = urllib.parse.urljoin(url, loc)
            parts = urllib.parse.urlsplit(nxt)
            if parts.scheme not in ("http", "https"):
                break
            if not self.host_allowed(nxt):
                self._audit(method, nxt, "blocked", "転送先がscope外のため追わない")
                break
            if (parts.hostname or "").lower() != (urllib.parse.urlsplit(url).hostname or "").lower():
                headers = {k: v for k, v in headers.items() if k.lower() not in CREDENTIAL_HEADERS}
            # 303 と、GET/HEAD 以外への 301/302 は、ブラウザと同じく本文なしの GET にする
            if resp.status == 303 or (resp.status in (301, 302) and method not in ("GET", "HEAD")):
                method, data = "GET", None
                headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            url = nxt
            resp = self._send(method, url, headers, data)
        return resp

    def _send(self, method: str, url: str, headers: dict, data: bytes | None) -> Response:
        """1回だけ送る（リダイレクトは追わない）。上限と間隔は転送のたびにも数える。"""
        if self.count >= self.max_requests:
            raise RequestLimit("リクエスト数の上限に達したため停止しました")
        wait = self.min_interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        self.count += 1
        self._last = time.monotonic()
        try:
            with _OPENER.open(req, timeout=self.timeout) as r:
                resp = Response(r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(MAX_BODY))
        except urllib.error.HTTPError as e:
            resp = Response(e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, e.read(1_000_000) if e.fp else b"")
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            self._audit(method, url, "error", str(getattr(e, "reason", e))[:200])
            return Response(0, {}, b"")
        self._audit(method, url, resp.status)
        return resp
