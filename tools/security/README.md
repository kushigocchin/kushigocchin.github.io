# セキュリティチェック（串ごっちん）

飲食店ホームページ共通のセキュリティ基盤です。Bar TEACHER と同じ仕組みを使っています。

```
python tools/security/security_check.py check --history  # 公開前チェック（全履歴の秘密情報も）
python tools/security/security_check.py csp              # <script> を変えたら必ず実行
python tools/security/security_check.py strip-meta       # 写真を足したら実行（位置情報を消す）
python tools/security/security_check.py live             # 公開後チェック（本番を読むだけ）
```

設定は `security.json`。GitHub Actions（`.github/workflows/security.yml`）が push のたびと毎週月曜に自動で実行します。
