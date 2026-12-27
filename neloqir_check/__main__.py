"""neloqir-check のコマンド入口。

  python3 -m neloqir_check lab  --project-dir runs/01-todo-A --report reports/01-todo-A
  python3 -m neloqir_check code ./my-app --report reports/my-app-code
  python3 -m neloqir_check url  https://myapp.example.com --scope scope.json --report reports/myapp-url
"""
from __future__ import annotations

import argparse
import os
import sys
import traceback

from .common import Report
from .static_scan import scan_code


EXIT_NOT_DONE = 3  # 中止・エラー・検査できなかった（問題の有無は分からない）


class Parser(argparse.ArgumentParser):
    """引数の間違いも、「緊急あり=2」と区別できる番号で終わる。"""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_NOT_DONE, f"{self.prog}: {message}\n")


def main(argv=None) -> int:
    try:
        return run(argv)
    except SystemExit as e:
        if not isinstance(e.code, str):
            raise
        print(e.code, file=sys.stderr)
    except Exception:
        traceback.print_exc()
    return EXIT_NOT_DONE


def run(argv=None) -> int:
    p = Parser(prog="neloqir_check", description="Supabase / Firebase アプリの設定ミス検査")
    sub = p.add_subparsers(dest="cmd", required=True)

    lab = sub.add_parser("lab", help="ローカルのSupabaseで検査1〜4を実行（テストユーザーを作って書き込む）")
    lab.add_argument("--project-dir", required=True, help="supabase start 済みのアプリのフォルダ")
    lab.add_argument("--report", help="レポートの出力先（拡張子なし）。.json / .md / .audit.jsonl を作る")
    lab.add_argument("--public-read", help="誰でも読めてよいテーブル（カンマ区切り）")
    lab.add_argument("--admin-only", help="管理者だけが書けるはずのテーブル（カンマ区切り）")
    lab.add_argument("--public-bucket", help="公開でよいバケット（カンマ区切り）")
    lab.add_argument("--url"), lab.add_argument("--anon-key"), lab.add_argument("--service-key")
    lab.add_argument("--db-url")
    lab.add_argument("--keep", action="store_true", help="テストユーザーとデータを消さずに残す")
    lab.add_argument("--allow-remote", action="store_true", help="ローカル以外を許可（自分のプロジェクトのみ）")

    code = sub.add_parser("code", help="コードとビルド成果物の静的検査（ネットワーク不使用）")
    code.add_argument("path")
    code.add_argument("--report")
    code.add_argument("--public-read", help="誰でも読めてよいテーブル（カンマ区切り）")

    url = sub.add_parser("url", help="公開中のURLの読み取り専用検査（scope.json 必須）")
    url.add_argument("url")
    url.add_argument("--scope", required=True, help="対象ホストと同意の確認を書いたJSON")
    url.add_argument("--report")
    url.add_argument("--public-read")
    url.add_argument("--tables", help="テーブル一覧が取れないときに検査するテーブル名（カンマ区切り）")
    url.add_argument("--supabase-url"), url.add_argument("--anon-key")
    url.add_argument("--interval", type=float, default=1.0, help="リクエスト間隔の秒数（初期値1秒）")
    url.add_argument("--max-requests", type=int, default=300)

    args = p.parse_args(argv)
    if args.cmd == "lab":
        from .lab import run_lab
        report = run_lab(args)
    elif args.cmd == "code":
        if not os.path.isdir(args.path):
            p.error(f"フォルダが見つかりません: {args.path}")
        report = Report("neloqir-check", "code", os.path.abspath(args.path))
        pr = {t.strip() for t in (args.public_read or "").split(",") if t.strip()}
        scan_code(args.path, report, pr)
    else:
        from .live_scan import scan_url
        report = scan_url(args)
    report.write(args.report)
    report.print_summary()
    if args.report:
        print(f"\nレポート: {args.report}.md / {args.report}.json")
    c = report.counts()
    if c["critical"] or c["high"]:
        return 2 if c["critical"] else 1
    return EXIT_NOT_DONE if any(f.check == "not-inspected" for f in report.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
