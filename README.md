# NetConfig Manager

ネットワーク機器のコンフィグ収集・世代管理・SSHターミナルを提供するWebアプリケーション

## アーキテクチャ

| コンポーネント | 技術 | 役割 |
|---|---|---|
| フロントエンド | React + Vite + xterm.js | UI・SSHターミナル（画面ごとにファイルを分け、開いたときに読み込む） |
| バックエンドAPI | FastAPI (Python 3.12) | REST API / WebSocket |
| 認証・認可 | JWT (PyJWT) + bcrypt + RBAC | ログイン・ロール別の権限制御 |
| コンフィグ収集 | Netmiko | マルチベンダーSSH収集 |
| SSHターミナル | Paramiko + WebSocket | インタラクティブシェル |
| 踏み台経由接続 | Paramiko (direct-tcpip) | 踏み台サーバ1段を経由した収集・ターミナル |
| 世代管理 | GitPython | コンフィグ差分・履歴 |
| DBマイグレーション | Alembic | 起動時に自動でスキーマを最新化 |
| 通知 | Webhook（Discord / Slack / Teams）・smtplib（メール。SMTP Auth・OAuth 2.0） | 変更・違反・収集失敗・システムの異常などの通知 |
| Ping監視 | icmplib + WebSocket / Celery | 登録機器・指定IPへの死活監視（deadman 風）と、常時監視（結果の記録・応答なしの通知） |
| モニタリング（試験導入） | pysnmp + Netmiko | SNMP による帯域の使用率・FW ルールのヒット数（既定は無効） |
| タスクキュー | Celery + Redis | 非同期収集・定期収集・定期コンプライアンスチェック（beat が毎分スケジュールを確認） |
| データベース | PostgreSQL 16 | デバイス情報・ユーザー・ログ |
| コンテナ | Podman / Docker | サービス管理 |

## 対応プラットフォーム（Netmiko経由）

Netmiko のドライバーがあり、コンフィグを取得するコマンドが決まっている機種に対応しています（56 種類）。一覧と取得コマンド・除外する行は `backend/app/services/config_service.py` の `PLATFORMS` で一元管理しており、画面の選択肢・表示名・構成図の既定アイコンもここから取得します（`GET /api/devices/platforms`）。

| メーカー | 機種（取得コマンド） |
|---|---|
| Cisco | IOS / IOS-XE / NX-OS / IOS-XR / ASA（`show running-config`）、Small Business Sx200・Sx300、WLC（`show run-config commands`）、SD-WAN（Viptela） |
| Juniper | JunOS（`show configuration \| display set`）、ScreenOS（`get config`） |
| Fortinet | **FortiGate / FortiOS**（`show`） |
| Palo Alto Networks | PAN-OS（設定モードの `show` を set 形式で取得） |
| Allied Telesis | **AlliedWare Plus**（`show running-config`。ログイン後に自動で enable） |
| 国内メーカー | Yamaha RTX / NVR / SWX（`show config`）、APRESIA AEOS |
| Arista / HPE・Aruba / Huawei / Dell | EOS、Comware・ProCurve・OS-Switch・AOS-CX・ArubaOS、VRP・VRP V8、OS10・OS9・OS6 |
| Extreme・Brocade・Ruckus | EXOS・VOSS・ERS・SLX・NOS（VDX）・NetIron・FastIron（ICX） |
| ルーター・FW・その他 | MikroTik RouterOS（`/export`）、VyOS、Ubiquiti EdgeRouter・EdgeSwitch、Nokia SR OS、Check Point Gaia、Hillstone、Alcatel-Lucent OmniSwitch、A10、Citrix NetScaler、NVIDIA / Mellanox Onyx、Ruijie、ZTE、TP-Link JetStream、NETGEAR、Broadcom ICOS、D-Link、Zyxel、IP Infusion OcNOS、Centec、FS、Eltex |

機種ごとの注意（機器登録画面にも表示されます）:

- **FortiGate**: Netmiko がページングを無効化するため、収集中だけ `config system console` の `output` を `standard` にし、終了時に元へ戻します。そのため収集用の管理者アカウントにはシステム設定の書き込み権限が必要です（常に `standard` にしておけば設定は変わりません）。`ENC` で表示される可逆暗号化の値（PSK 等）と秘密鍵は取得のたびに変わるため伏せ字にして保存します（管理者パスワードのハッシュ `SH2` / `PB2` はそのまま）。`#conf_file_ver` の行は除外します
- **AlliedWare Plus**: `show running-config` には特権モードが必要なため、Enable パスワードが未設定でも自動で `enable` します。旧 CentreCOM（AlliedWare、`Manager >` のプロンプト）は Netmiko のドライバーが無いため未対応です
- **Yamaha**: `show config` に管理者モードが必要な機種があるため、Enable パスワード欄に administrator のパスワードを設定してください。`console character` が sjis の場合、日本語の部分は正しく取得できません
- 今回追加した機種は、疑似機器（テスト用 SSH サーバー）で取得の流れを確認したもので、実機での確認はしていません。動かない機種があれば、取得コマンドや除外パターンを `PLATFORMS` で調整してください

収集時、タイムスタンプなど取得のたびに変わる行（`! Last configuration change at ...` 等）は除外してから保存するため、実際に設定が変わったときだけ新しい世代が作られます。除外パターンは `backend/app/services/config_service.py` の `PLATFORMS` で調整できます。機種のコードを変えずに、画面から行を追加することもできます（[「収集時に無視する行」](docs/features.md#収集時に無視する行正規表現)）。

ページング（`--More--` 等）はログイン時に自動で無効化します（`terminal length 0` / `screen-length` / `set cli pager off` / `console lines infinity` 等）。権限不足などで無効化できず出力が途中で止まった場合は、タイムアウトを待たずに収集エラーとし、不完全なコンフィグは保存しません。

## はじめに

- 導入は [docs/setup.md](docs/setup.md) の手順で行います。サーバーで `bash scripts/setup.sh` を実行すると、前提の確認・`.env` の作成・ビルド・起動までを行います。
- 更新も同じ `bash scripts/setup.sh` です（`git pull` → 再ビルド → コンテナの再作成）。`.env` は初回だけ作られ、上書きされません。
- 版ごとの変更と、更新で変わる点は [CHANGELOG.md](CHANGELOG.md) にまとめています。更新の前に、上げる版の項目を確かめてください。
- `.env` の項目は [docs/configuration.md](docs/configuration.md)、バックアップなどの運用は [docs/operations.md](docs/operations.md) を参照してください。
- 初回のログインに使う初期管理者のパスワードの扱いは、[docs/security.md の「初期管理者のパスワード（控え方と、失ったとき）」](docs/security.md#初期管理者のパスワード控え方と失ったとき)を参照してください。

## ドキュメント

| ファイル | 何が書いてあるか | 主な見出し |
| --- | --- | --- |
| [docs/setup.md](docs/setup.md) | 導入・更新、本番の構成（RHEL 10・Ubuntu 24.04 LTS・HTTPS） | 対応 OS・前提条件・自動セットアップ・プロキシ環境での導入・Ubuntu 24.04 LTS で使う・起動（本番）・HTTPS 化・RHEL 10 本番設定 |
| [docs/configuration.md](docs/configuration.md) | `.env` の環境変数と、外部への接続の設定 | 環境変数設定・外部への接続（プロキシ・組織の CA） |
| [docs/operations.md](docs/operations.md) | 日々の運用の手順 | バックアップと復元・システム状態・外部の監視システムから監視する（Prometheus 形式）・監査ログの転送と改ざん検知・調査用のログをまとめる・暗号鍵の入れ替え |
| [docs/features.md](docs/features.md) | 画面と機能の使い方・仕様 | 機器のグループ・機器の CSV 一括登録・認証情報プロファイル・構成図・コンプライアンスチェック・Ping監視・脆弱性とサポート期限・通知・ヘルプ・コマンド実行・外部 Git への push・アクティビティ・世代管理・収集時に無視する行 ほか |
| [docs/security.md](docs/security.md) | 権限・監査・認証・セキュリティの対策 | 監査ログ・監査ログの外部転送と改ざん検知・ユーザーと権限（RBAC）・API トークン・セキュリティ・コンテナの権限 |
| [docs/monitoring/](docs/monitoring/README.md) | Zabbix・Prometheus から監視する設定の例 | Zabbix 7.0 のテンプレート・Prometheus の scrape 設定とアラートのルール・取り込みの手順 |
| [docs/development.md](docs/development.md) | 開発者向けの情報 | 起動（開発）・テスト（依存パッケージの更新・Dependabot）・ディレクトリ構成 |
| [CHANGELOG.md](CHANGELOG.md) | 版ごとの変更と、更新で変わる点 | 各版の追加・変更・修正・セキュリティ・更新時の注意 |

今後の予定・残した課題は Notion で管理しています。

## ライセンス

[MIT License](LICENSE) です。

依存しているライブラリは、それぞれのライセンスに従います（2026-12 時点の調査）。

- backend（Python）: 大半は MIT・BSD・Apache-2.0。LGPL のものは Paramiko・scp（LGPL-2.1）と icmplib（LGPL-3.0）の 3 つで、どれも改変せずに依存として使っています
- frontend（npm）: 直接の依存は MIT（開発用の TypeScript・Playwright は Apache-2.0）
- 同梱しているフォント（Inter・JetBrains Mono・Noto Sans JP）: SIL Open Font License 1.1
- GPL・AGPL のものはありません

依存を足す・更新するときは、ライセンスも確かめてください。
