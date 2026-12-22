# HTTP / HTTPS 共通の設定（http.conf・https.conf の server から include する）

root /usr/share/nginx/html;
index index.html;
# CSV の一括登録（画面と backend の上限は 1MB）は multipart の付加分だけ大きくなるので、余裕を持たせる
client_max_body_size 2m;
server_tokens off;

# セキュリティヘッダー（server に書くと、add_header の無い location すべてに付く。
# location の中に add_header を足すと、ここのヘッダーがその location では付かなくなるので足さないこと）
add_header X-Content-Type-Options nosniff always;
add_header X-Frame-Options DENY always;  # CSP の frame-ancestors 'none' と同じ意味（古いブラウザ向けに残す）
add_header Referrer-Policy same-origin always;
# CSP の値は csp.inc の map で決める（今はどのパスも同じ値）
add_header Content-Security-Policy $ncm_csp always;
# このアプリで使わないブラウザの機能（カメラ・マイク・位置情報など）を無効にする
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()" always;

# REST API / WebSocket（SSHターミナル・Ping監視）を backend へ中継
location /api/ {
    proxy_pass http://backend:8000;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_set_header Host $host;
    # 前段のプロキシは nginx だけなので、クライアントが送った X-Forwarded-For は引き継がずに上書きする
    # （引き継ぐと監査ログの接続元 IP を偽装できる）
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    # ターミナルの無操作時間で切断されないよう長めに取る
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}

# API ドキュメント（/docs・/openapi.json）は中継しない（ログインなしで見られ、Swagger UI は CDN のスクリプトを読むため）。
# 一覧は backend のコンテナで python -m app.tools.api_list（README「API トークン」）

location /assets/ {
    # location 内で add_header を使うと server の add_header が継承されなくなるため expires のみ
    expires 1y;
}

# SPA: 存在しないパスは index.html を返す
location / {
    try_files $uri $uri/ /index.html;
    expires -1;
}
