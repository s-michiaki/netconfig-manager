#!/usr/bin/env bash
# 画面テスト用の backend を起動する（Playwright の webServer から呼ばれる）
#   一時ディレクトリに SQLite・コンフィグ履歴を作り、seed.py で初期データを入れてから uvicorn を起動する
#   PostgreSQL / Redis / 実機は使わない
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$HERE/../../backend"
PYTHON="${PYTHON:-python3}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ncm-e2e-XXXXXX")"

export SECRET_KEY="e2e-secret-key-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
DEVICE_ENCRYPTION_KEY="$("$PYTHON" -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
export DEVICE_ENCRYPTION_KEY
export DATABASE_URL="sqlite+aiosqlite:///$WORK/e2e.db"
export GIT_REPO_PATH="$WORK/configs"
export SSH_KNOWN_HOSTS="$WORK/ssh/known_hosts"
export TERMINAL_LOG_PATH="$WORK/terminal-logs"
export ADMIN_USERNAME=admin
export ADMIN_PASSWORD="${E2E_ADMIN_PASSWORD:-initial-pass-123}"
# 既存の spec が使う admin には、最初のログインでのパスワードの変更を求めない（求める流れは first1 で確かめる。seed.py）
export ADMIN_MUST_CHANGE_PASSWORD=false
export ALLOWED_ORIGINS=""
export MONITORING_ENABLED=false  # 試験導入の機能は既定（無効）のまま確認する
export VULN_ENABLED=true  # 脆弱性・サポート期限の画面は有効で確認する（見本のデータは seed.py。API は外部へつながない。取得は worker だけ）
# 外部への接続: つながらない 127.0.0.1 のポートを、認証情報つきのプロキシに設定する（外へは出ない。画面に認証情報が出ないことを確かめる）
export OUTBOUND_PROXY="http://e2e-proxy-user:e2e-proxy-secret@127.0.0.1:9"
export OUTBOUND_NO_PROXY="intranet.example.test"
export REDIS_URL="redis://127.0.0.1:1/0"  # 使わない（収集などのタスクは投入しない画面だけを確認する）

cd "$BACKEND"
"$PYTHON" "$HERE/seed.py"
# 初期管理者は作成済み。本番の運用と同じく ADMIN_PASSWORD を消してから起動する（システム状態の「ADMIN_PASSWORD が残っている」の
# 注意を出さない。出るのは利用者が作成済みで .env に残っているとき）
unset ADMIN_PASSWORD
exec "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "${E2E_API_PORT:-8000}" --log-level warning
