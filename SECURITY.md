# セキュリティポリシー

このツール自体の脆弱性を見つけた場合は、公開の Issue ではなく、GitHub の「Report a vulnerability」（Private vulnerability reporting）から非公開で報告してください。

## このリポジトリで守っていること

- 外部パッケージに依存しない（標準ライブラリのみ）
- GitHub Actions を使う場合は、タグではなくコミットのフルSHAで固定し、`permissions` は最小にする
- リリースはまだ作っていない（`main` のコードをそのまま使う）。リリースを作るときは署名を付ける
- 検査結果・作業ログ・scope.json はリポジトリに含めない（.gitignore 済み）
