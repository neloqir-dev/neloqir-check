"""秘密情報の検出パターン。

正規表現だけで決めつけず、Supabase の JWT は中身（role）を読んで判定する。
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
SUPABASE_URL_RE = re.compile(r"https://([a-z0-9]{16,24})\.supabase\.co")
FIREBASE_DB_RE = re.compile(
    r"https://[a-z0-9-]+\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)")
PUBLIC_ENV_SECRET_RE = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*"
    r"(?:SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|ADMIN_KEY|OPENAI|ANTHROPIC|STRIPE_SECRET)[A-Z0-9_]*\b")

# sk- の前が英数字かハイフンなら、task-... や desk-... のような言葉の途中（\\n などの後ろは除く）
OPENAI_RE = re.compile(r"(?:(?<![A-Za-z0-9-])|(?<=\\[nrt]))sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}")


def looks_random(value: str) -> bool:
    """小文字の言葉をハイフンでつないだだけの名前（CSSのクラスなど）は、鍵と見なさない。"""
    if re.search(r"[A-Z]", value):
        return True
    return any(re.search(r"[0-9]", run) for run in re.findall(r"[a-z0-9]{24,}", value))


# (名前, 正規表現, 重大度, 直し方)
PATTERNS = [
    ("Supabase secret key (sb_secret_)", re.compile(r"sb_secret_[A-Za-z0-9_-]{20,}"), "critical",
     "すぐにSupabaseのダッシュボードでキーを無効化して再発行し、サーバー側だけで使う"),
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), "critical",
     "キーを無効化し、AIの呼び出しはサーバー（Edge Function等）経由にする"),
    ("OpenAI API key", OPENAI_RE, "critical",
     "キーを無効化し、AIの呼び出しはサーバー（Edge Function等）経由にする"),
    ("Stripe live secret key", re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{20,}"), "critical",
     "Stripeでキーをロールし、サーバー側だけで使う"),
    ("Stripe test secret key", re.compile(r"sk_test_[0-9A-Za-z]{20,}"), "medium",
     "テスト用でもフロントに置かない"),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "critical",
     "IAMでキーを無効化して再発行する"),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"), "critical",
     "GitHubでトークンを失効させる"),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "critical",
     "Slackでトークンを失効させる"),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----"), "critical",
     "鍵を作り直し、リポジトリの履歴からも消す"),
    ("Google API key (AIza)", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "medium",
     "Firebaseのウェブ用キーなら公開前提だが、Google Cloudでリファラー/API制限を必ず設定する。Gemini等のキーならサーバー側へ移す"),
]

PLACEHOLDER_HINTS = ("your", "xxxx", "example", "placeholder", "dummy", "<", "changeme", "replace")


@dataclass
class SecretHit:
    name: str
    severity: str
    value: str
    fix: str


def b64url_json(segment: str):
    try:
        pad = "=" * (-len(segment) % 4)
        return json.loads(base64.urlsafe_b64decode(segment + pad).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def jwt_role(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    payload = b64url_json(parts[1])
    if not isinstance(payload, dict):
        return None
    return payload.get("role")


def find_secrets(text: str) -> list[SecretHit]:
    hits: list[SecretHit] = []
    seen: set[str] = set()
    for m in JWT_RE.finditer(text):
        tok = m.group(0)
        if tok in seen:
            continue
        seen.add(tok)
        role = jwt_role(tok)
        if role in ("service_role", "supabase_admin"):
            hits.append(SecretHit(f"Supabase {role} キー（JWT）", "critical", tok,
                                  "RLSを素通りする管理者キー。すぐに再発行し、フロントのコードとビルドから消す"))
    for name, rx, sev, fix in PATTERNS:
        for m in rx.finditer(text):
            val = m.group(0)
            if val in seen:
                continue
            low = val.lower()
            if any(h in low for h in PLACEHOLDER_HINTS):
                continue
            if rx is OPENAI_RE and not looks_random(val):
                continue
            seen.add(val)
            hits.append(SecretHit(name, sev, val, fix))
    return hits


def find_public_keys(text: str) -> dict:
    """フロントに置かれる前提の公開キー（anon / publishable）と接続先URLを集める。"""
    anon = sorted({t for t in JWT_RE.findall(text) if jwt_role(t) == "anon"})
    publishable = sorted(set(re.findall(r"sb_publishable_[A-Za-z0-9_-]{20,}", text)))
    urls = sorted({f"https://{m}.supabase.co" for m in SUPABASE_URL_RE.findall(text)})
    fb = sorted(set(FIREBASE_DB_RE.findall(text)))
    return {"anon_keys": anon, "publishable_keys": publishable, "supabase_urls": urls, "firebase_dbs": fb}
