# 外部の監視システムの設定の例（Zabbix・Prometheus）

NetConfig Manager の `GET /api/metrics`（Prometheus の text 形式）を、Zabbix 7.0 と Prometheus から取りに来るための設定の例です。出るメトリクスの名前・意味は、[docs/operations.md の「外部の監視システムから監視する（Prometheus 形式）」](../operations.md#外部の監視システムから監視するprometheus-形式)の表を参照してください（ここには重複して書きません）。

| ファイル | 内容 |
|---|---|
| `zabbix_template_netconfig_manager.yaml` | Zabbix 7.0 のテンプレート（取り込み用の YAML） |
| `prometheus.yml.example` | Prometheus の `scrape_configs` の例 |
| `prometheus_alerts.yml.example` | Prometheus のアラートのルールの例 |

## 確認していないこと（先にお読みください）

- **Zabbix 7.0 向けに作っています。** ほかの版（6.0 LTS・7.2 など）では、キーの名前や前処理の種類が違い、そのままでは取り込めないことがあります。
- **この設定の例は、Zabbix・Prometheus の実機に取り込んで確かめていません。** キーの名前・値の型（スカラーは文字列）・`value_type` などは、Zabbix 7.0 の公式ドキュメントと公式のテンプレート（`release/7.0` の `templates/`）を参考に合わせてありますが、取り込みの検査を通ることまでは確かめていません。YAML としての読み取り・値の型と、メトリクスの名前がアプリの出力と一致することは自動テスト（`backend/tests/test_monitoring_examples.py`）で確かめています。取り込みで警告が出たときは、環境に合わせて直してください。
- Prometheus の 2 つの `.example` は、`promtool` での確認もしていません。置いたあと、下の手順の `promtool check` で確かめてください。
- しきい値（マクロ・`for:`）は目安です。収集・バックアップの間隔に合わせて調整してください。

## 1. アプリ側で有効にする

`.env` に次を書いて `setup.sh` で反映します（トークンは `openssl rand -hex 32` などで作る 24 文字以上の値。ログイン用のトークンとは別の値です）。

```
METRICS_ENABLED=true
METRICS_TOKEN=<作った値>
```

トークンはコマンドの引数に書かず（シェルの履歴・`ps` に残ります）、ヘッダーをファイルに書いて読ませます。

```bash
umask 077
printf 'Authorization: Bearer %s\n' "$(cat /etc/prometheus/netconfig-manager.token)" > /tmp/ncm.hdr
curl -H @/tmp/ncm.hdr https://ncm.example.internal/api/metrics
rm -f /tmp/ncm.hdr
```

`netconfig_up 1` などの行が返ることを確かめます（無効のときは 404、トークンの誤りは 401、未設定・短いときは 503）。

## 2. Zabbix 7.0

### テンプレートの取り込み

1. 「データ収集」→「テンプレート」→「インポート」で、`zabbix_template_netconfig_manager.yaml` を選んで取り込みます。
2. 「NetConfig Manager by HTTP」（グループ `Templates/Applications`）ができます。

### ホストへの割り当てとマクロ

1. 監視用のホストを作ります（エージェントのインターフェースは使いません。ホスト名は任意）。
2. そのホストにテンプレート「NetConfig Manager by HTTP」を割り当てます。
3. ホストの「マクロ」（「継承したマクロ」を含む表示）で、次を設定します。

| マクロ | 意味 | 既定 |
|---|---|---|
| `{$NCM.URL}` | アプリの URL（末尾のスラッシュなし） | `https://ncm.example.internal` |
| `{$NCM.TOKEN}` | `.env` の `METRICS_TOKEN` と同じ値。**秘密のマクロ**（値は空で入れてあり、ホストで設定します） | （空） |
| `{$NCM.COLLECT.FAIL.MAX}` ほか | しきい値・時間（テンプレートのマクロの一覧と説明を参照） | 0 など |

### 取得の確認

- 「監視データ」→「最新データ」で、ホストの「NetConfig Manager: アプリの応答」などに値が入ることを確かめます（1 分ほどかかります）。
- 親のアイテム「NetConfig Manager: メトリクスの取得」は、履歴を保存しない設定です。値を見たいときは、アイテムの「テスト」で「値を取得」してください。エラーのとき（401・404・503・証明書の検証の失敗など）は、このアイテムのエラー表示に理由が出ます。
- 「システム状態の項目の検出」が、取得した値から項目を見つけてアイテムとトリガーを作ります（作られるまで、検出の実行の間隔の分だけ待ちます）。`db`・`redis`・`worker` などの「システム状態 [項目]」のアイテムとトリガーが並びます。

### 中身

- 親のアイテム（HTTP エージェント）: `/api/metrics` を 1 分ごとに取得し、`Authorization: Bearer {$NCM.TOKEN}` を付けます。証明書の検証は**有効**（`verify_peer`・`verify_host`）です。
- 依存アイテム: 機器の数・収集・コンプライアンス・変更・Ping・バックアップ・ディスク・証明書など、メトリクスごとに前処理「Prometheus パターン」で取り出します。値が出ない項目がある（機能を使っていない・記録がない）メトリクスは、その回の値を捨てます。
- システム状態の項目（`netconfig_component_status{component}`）は、項目がアプリ側で増えるため、「Prometheus から JSON」＋ローレベルディスカバリで項目ごとにアイテムとトリガー（異常=重要度「重度の障害」、注意=「警告」）を作ります。`{$NCM.COMPONENT.NOT_MATCHES}` で、不要な項目を検出から外せます。
- 機器の数（`state` が `all`・`active`・`inactive` の 3 つ）は値が決まっているため、個別のアイテムにしています。
- トリガー: メトリクスを取得できない（データなし）、システム状態の異常・注意、収集の失敗・長期間の未収集・最終成功からの経過、Ping の応答なし、バックアップの経過、コンプライアンス違反、「想定外」の変更。

### 自己署名の証明書・組織内の CA のとき

HTTP エージェントのアイテムの証明書の検証は、Zabbix サーバー（プロキシ経由なら Zabbix プロキシ）の設定ファイルの `SSLCALocation`（CA の証明書を置くディレクトリ。libcurl の `CURLOPT_CAPATH` として使われるため、OpenSSL の c_rehash などでハッシュ名のリンクを作っておきます）に、その CA の証明書を置いて通します。検証を止めたいときだけ、テンプレートの親のアイテムの「SSL 証明書の検証」を外してください（通信の相手を確かめられなくなるため、お勧めしません）。

## 3. Prometheus

1. トークンの値だけを書いたファイルを作り、所有者を Prometheus を動かす利用者（例: `prometheus`）にし、権限を 600 にします（例: `/etc/prometheus/netconfig-manager.token`）。
2. `prometheus.yml.example` の job を `prometheus.yml` の `scrape_configs` に足し、`targets`・`ca_file` などを環境に合わせます。組織内の CA の証明書なら `tls_config.ca_file` にその CA を指定します（公的な認証局の証明書なら不要です）。
3. `prometheus_alerts.yml.example` を、Prometheus のルールのディレクトリへ置きます（例: `/etc/prometheus/rules/netconfig_manager_alerts.yml`）。`prometheus.yml` の `rule_files` に指定します。
4. 確認して、再読み込みします。

```bash
promtool check config /etc/prometheus/prometheus.yml
promtool check rules /etc/prometheus/rules/netconfig_manager_alerts.yml
# 問題がなければ、Prometheus を再読み込み（systemd なら）
sudo systemctl reload prometheus
```

5. Prometheus の画面の「Status」→「Targets」で `netconfig-manager` が UP になること、`netconfig_up` を検索して 1 が返ることを確かめます。

## メトリクスの名前が変わったとき

アプリ側でメトリクスの名前を変えると、この設定の例も直す必要があります。`backend/tests/test_monitoring_examples.py` が、Zabbix のテンプレートとアラートのルールに出てくる `netconfig_*` の名前を、実際の `/api/metrics` の出力と突き合わせます。テストが落ちたら、名前の直し忘れです。
