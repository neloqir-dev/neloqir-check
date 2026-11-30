# セキュリティポリシー

このツール自体の脆弱性を見つけた場合は、公開の Issue ではなく、GitHub の「Report a vulnerability」（Private vulnerability reporting）から非公開で報告してください。

## このリポジトリで守っていること

- 外部パッケージに依存しない（標準ライブラリのみ）
- GitHub Actions を使う場合は、タグではなくコミットのフルSHAで固定し、`permissions` は最小にする
- リリースはまだ作っていない（`main` のコードをそのまま使う）。リリースを作るときは署名を付ける
- 検査のレポート（`reports/`）・作業ログ・検査したアプリ（`runs/`）・scope.json はリポジトリに含めない（.gitignore 済み）
- 例外として、自分で作った実験用アプリ10本の集計（`results/record.csv`）と記事の下書き（`docs/`）は含めている。依頼者や第三者のアプリの情報は入っていない
