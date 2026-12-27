# neloqir-check

Supabase / Firebase で作ったアプリの「設定ミス」を見つける検査ツールです。Python 3.10 以上の標準ライブラリだけで動き、外部パッケージは使いません（依存が増えるほど供給網攻撃の入口が増えるため）。

| コマンド | 対象 | 書き込み | 用途 |
|---|---|---|---|
| `lab` | 自分のPCのSupabase（`supabase start`） | する（テスト用ユーザーとデータ。終了時に削除） | 実験・自分のアプリの検査（検査1〜4） |
| `code` | ソースコードとビルド成果物のフォルダ | しない・通信しない | 秘密キー、RLSの書き忘れ、Firebaseルール |
| `url` | 公開中のURL（scope.json に書いたホストだけ） | しない（読み取りのみ・件数だけ記録） | 依頼者の本番環境の外部確認 |

## lab で調べること

1. **RLSとポリシー**（DBに直接問い合わせ。`psql` か `docker` が必要）: RLS無効のテーブル、`using (true)`、`auth.role()` だけの条件、`with check` 漏れ、SECURITY DEFINER 関数、RLSを素通りするビュー
2. **未ログイン**（anonキーだけ）: 読める・作れる・書き換えられる・消せる
3. **テストユーザーAとB**: BがAの行を読む／書き換える／消す／A名義で作る、一般ユーザーが自分の `role` や `credits` を書き換える（権限昇格）、管理者専用テーブルへの書き込み
4. **Storageと秘密キー**: 公開バケット、他人のファイルの閲覧・上書き・削除、未ログインのアップロード・一覧取得、フロントへの service_role キー混入

## 使い方

```bash
# 実験（prompts/README.md の手順でアプリを作ったあと）
cd runs/01-todo-A && supabase start && cd -
python3 -m neloqir_check lab --project-dir runs/01-todo-A --report reports/01-todo-A

# 公開してよいテーブル・バケット、管理者専用テーブルを指定する例
python3 -m neloqir_check lab --project-dir runs/05-blog-admin-A \
  --public-read articles,comments --admin-only articles --report reports/05-blog-admin-A

# コードだけ見る（通信なし）
python3 -m neloqir_check code ./my-app --report reports/my-app-code

# 公開中のURL（所有者の同意を得たものだけ）
cp scope.example.json scope.json   # 中身を書き換える
python3 -m neloqir_check url https://myapp.example.com --scope scope.json --report reports/myapp-url
```

レポートは `.md`（読む用）、`.json`（集計用）、`.audit.jsonl`（いつ何を送ったかの作業ログ。本文やキーは含まない）の3つが出ます。終了コードは「緊急あり=2、高あり=1、なし=0」なので、CIでも使えます。中止・エラー・ページの中身を見られなかったときは 3 です（問題がないという意味ではありません）。

## 10本のアプリで試した記録

Claude Code に5種類のアプリを、指示文A（普通の依頼）とB（「セキュリティにも気をつけて。」を足したもの）で作らせ、このツールで検査しました。

- [記事：「セキュリティにも気をつけて」の一言で、AIが作るアプリは変わるのか](docs/article.md)
- [10本の記録（CSV）](results/record.csv)
- [使った指示文と進め方](prompts/README.md)

記録と記事の件数は、2026-12-01 の版のツールの結果です。そのあと `.gitignore` の見分けを直したので、今の版では 02-A・03-A・03-B・04-B の「要確認」が1件ずつ減ります（守られている `.env.local` への、まちがった警告でした）。緊急と高は変わりません。

## 安全のための作り

- `lab` はローカル（127.0.0.1 / localhost）以外を拒否する
- `url` は scope.json の `owner_confirmed: true` と `allowed_hosts`、有効期限を確認し、一覧にないホストへは1リクエストも送らない。初期設定で1秒に1リクエスト、最大300リクエスト
- `url` は書き込みを一切しない。テーブルは件数だけを数え、中身を保存しない。転送先がスコープ外、回数の上限、多すぎる・大きすぎるファイルなどで見ていないものは、レポートに書く
- レポートに出る秘密情報はすべて伏せ字（先頭6文字と末尾4文字だけ）。URL に入ったキーやトークンの値も伏せる
- テスト用のユーザー・行・ファイルは終了時に削除する（`--keep` で残せる）

## 検査しないこと（手動で確認する）

Realtime のチャンネル権限、Edge Functions の中身、業務ロジック（決済のすり抜け、予約の重複など）、依存ライブラリの既知の脆弱性（OSV-Scanner などを併用）。検出がなかったことは安全の保証ではありません。自動の結果は、記事やレポートに載せる前に必ず手で再現してください。

## 法律とマナー

自分のアプリ、または所有者から書面で同意を得たアプリ以外には使わないでください。善意でも、許可のない検査は法的な問題になり得ます。

## テスト

```bash
python3 tests/run_tests.py
```

脆弱な設定と安全な設定の2種類の模擬Supabaseに対して、検出漏れと誤検知の両方を確認します。

## ライセンス

[MIT License](LICENSE)
