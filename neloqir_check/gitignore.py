""".gitignore の読み取り（git コマンドを使わない）。

検査するフォルダの中にある .gitignore だけを見る。後ろの行ほど優先、! は打ち消し、
親フォルダが除外されていれば中のファイルも除外、という git の決まりに合わせる。
"""
from __future__ import annotations

import os
import re


def _to_regex(pattern: str) -> str:
    out, i = "", 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i) and (i == 0 or pattern[i - 1] == "/"):
            out, i = out + "(?:[^/]+/)*", i + 3
            continue
        if pattern[i:] == "**" and (i == 0 or pattern[i - 1] == "/"):
            return out + ".+"
        end = pattern.find("]", i + 2) if c == "[" else -1
        if c == "*":
            out += "[^/]*"
        elif c == "?":
            out += "[^/]"
        elif end > 0:
            body = pattern[i + 1:end].replace("\\", "\\\\")
            out += "[" + ("^" + body[1:] if body[0] in "!^" else body) + "]"
            i = end
        elif c == "\\" and i + 1 < len(pattern):
            i += 1
            out += re.escape(pattern[i])
        else:
            out += re.escape(c)
        i += 1
    return out


def _load(path: str) -> list[tuple[re.Pattern, bool, bool]]:
    """1行ごとに (正規表現, 打ち消しか, フォルダだけか) を返す。"""
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    rules = []
    for line in lines:
        line = re.sub(r"(?<!\\)\s+$", "", line)
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        line = line[1:] if negated else line
        only_dir = line.endswith("/")
        line = line.rstrip("/")
        if not line:
            continue
        # 途中に / があれば .gitignore のある場所から、なければどの深さでも当てる
        prefix = "" if "/" in line else "(?:.*/)?"
        try:
            rules.append((re.compile(prefix + _to_regex(line.lstrip("/")) + r"\Z", re.S), negated, only_dir))
        except re.error:
            continue
    return rules


class GitIgnore:
    def __init__(self, root: str):
        self.root = root
        self._rules: dict[str, list] = {}

    def _match(self, rel: str, is_dir: bool) -> bool:
        parts = rel.split("/")
        ignored = False
        for i in range(len(parts)):
            base = "/".join(parts[:i])
            if base not in self._rules:
                self._rules[base] = _load(os.path.join(self.root, base, ".gitignore"))
            for rx, negated, only_dir in self._rules[base]:
                if (is_dir or not only_dir) and rx.match("/".join(parts[i:])):
                    ignored = not negated
        return ignored

    def ignores(self, rel: str) -> bool:
        parts = rel.replace(os.sep, "/").split("/")
        return any(self._match("/".join(parts[:i]), i < len(parts)) for i in range(1, len(parts) + 1))
