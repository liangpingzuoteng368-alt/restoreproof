# Week 2 検証契約

| 判定 | 意味 | CLI 終了コード |
| --- | --- | --- |
| PASS | 対象チェックを実施し、期待値と一致 | 0（全必須チェックが PASS のとき） |
| FAIL | 検証対象に不一致または復元エラーを検出 | 1 |
| INCOMPLETE | 必須チェックの根拠不足、実行不能、隔離・破棄未確認、または検証による DB 変更 | 2 |
| SKIPPED | 前提を満たさず未実施、または対象外 | 個別チェックの判定 |

全体判定は FAIL を優先し、それ以外で必須項目がすべて PASS の場合に限り PASS。ネイティブ実行ではコンテナ隔離を INCOMPLETE とする。

## 取得時マニフェスト

UTF-8 JSON の v1。取得側は単一スナップショットに対応するダンプ・件数・カナリアを記録する。合成データではダンプ前に既知のワークフロー名の変更をコミットする。

| フィールド | 制約 |
| --- | --- |
| schema_version | 整数 1 |
| backup_sha256 | カスタム形式 PostgreSQL ダンプの SHA-256（16進64桁） |
| n8n_version | 取得時バージョンの空でない文字列 |
| counts | workflow_entity、credentials_entity をキーとする非負整数 |
| canary | workflow_id と workflow_name をキーとする空でない文字列。復元先の public.workflow_entity で同一行に両者が存在すること |
| integrity | 任意。取得時の整合性判定 PASS または FAIL |

マニフェストはダンプと別の改変不能ストレージに保存し、独立した信頼経路から生バイトの SHA-256 を渡す。CLI は別ディレクトリとダイジェスト一致を検査する。保存先の不変性は運用側の前提とする。バイナリデータとコミュニティノードの有無は今回のスキーマに含めない。

## 異常系の期待判定

| 入力 | 対象チェック | 全体 |
| --- | --- | --- |
| ダンプの1バイト改変 | ハッシュ FAIL、復元 SKIPPED | FAIL |
| 件数ずれ | 件数 FAIL | FAIL |
| 件数一致、カナリア欠落 | 鮮度 FAIL | FAIL |
| 正常なダンプをネイティブ検証 | ハッシュ・復元・件数・鮮度 PASS、隔離 INCOMPLETE | INCOMPLETE |
| 異なる鍵で復号を実行して失敗 | 復号 FAIL | FAIL |
| 鍵なし | 復号 INCOMPLETE | INCOMPLETE |
| 復号 CLI 実行前後で件数・最新 migration・スキーマが変化 | 汚染 INCOMPLETE | INCOMPLETE |

## 検証ログ

指定パスに UTF-8 JSON を排他的に新規保存する。record に UTC 開始・終了日時、期待・実測ハッシュ、判定・理由を記録する。record_sha256 は Python の json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) を UTF-8 にしたバイト列の SHA-256。ログのハッシュは内容照合用で、監査保管時はログ自体を改変不能な保存先へ移す。
