# 開発

開発用の起動・テスト・依存パッケージの更新・ディレクトリ構成をまとめています。

[README へ戻る](../README.md)

## 目次

- [起動（開発）](#起動開発)
- [テスト](#テスト)
- [スキーマの変更（マイグレーション）](#スキーマの変更マイグレーション)
- [ディレクトリ構成](#ディレクトリ構成)

## 起動（開発）

```bash
# Podman の場合
podman-compose up -d

# Docker の場合
docker compose up -d

# 初期管理者のパスワード確認（ADMIN_PASSWORD 未設定の場合）
podman-compose logs backend | grep 初期管理者
```

| サービス | URL |
|---|---|
| フロントエンド | http://localhost:3000 |
| API の一覧（開発用。`DOCS_ENABLED=true` のとき。`docker-compose.yml` は既定で有効） | http://localhost:8000/docs（OpenAPI: `/openapi.json`） |

初期管理者は、最初のログインでパスワードの変更を求められます（変更するまで、ほかの画面は使えません）。

## テスト

PostgreSQL / Redis 不要（SQLite・fakeredis・テスト用SSHサーバーを使用）。

```bash
cd backend
pip install --require-hashes -r requirements-dev.txt   # 本番の依存も同じ版で含む（Python 3.12 推奨）
pytest
```

コンテナ内で実行する場合:

```bash
docker compose run --rm backend sh -c "pip install --require-hashes -r requirements-dev.txt && pytest"
```

リンター（ruff。設定は `backend/ruff.toml`）:

```bash
cd backend
ruff check .          # 指摘の確認
ruff check --fix .    # 自動で直せるものを修正
```

frontend のリンター（ESLint）と単体テスト（Vitest）:

```bash
cd frontend
npm run lint    # ESLint（設定は eslint.config.js）。error も warn も 1 件でもあれば失敗する（--max-warnings 0）
npm run test    # Vitest を 1 回実行して終わる（watch にしない）。テストは src/__tests__/*.test.ts(x)
```

- リンター: `typescript-eslint` の recommended（型情報を使わない側）と、React hooks の規則（`rules-of-hooks`・`exhaustive-deps` とも warn 以上で、warn も 0 件にする）、`eqeqeq`（`x == null` だけは意図して使っているので許す）。対象は `src/`・`e2e/`・設定ファイル。`no-irregular-whitespace` は、画面の文言に全角空白・NBSP をわざと使っているため、文字列・テンプレート・JSX の文字の中は見ない（コードの位置にあるものは検出する）
- **規則を外している所**: 無い。`react-hooks/exhaustive-deps` の警告は 0 件で、CI も `--max-warnings 0` なので、増えると失敗する。「検索」を押したときだけ読む一覧（`ActivityPage.tsx`・`AuditPage.tsx` の `load`）は、依存を足さず effect の側に理由つきの `eslint-disable-line` を付けている（入力のたびに読み直さないため）。そのほかは依存を足す・変数に出す・引数で渡すなどで直した（動きは `src/__tests__/pageEffects.test.tsx` で確認）
- ページ・部品のファイル（`src/pages/*.tsx`・`src/components/*.tsx`）からは、コンポーネント以外（関数・フック・定数）を `export` しない（開発時の Fast Refresh が効かず、編集のたびにページ全体が再読み込みになるため）。ESLint の `react-refresh/only-export-components`（`eslint-plugin-react-refresh`）が、この 2 つのフォルダで error にする（型の `export` は対象外。`auth.tsx`・`idle.tsx`・`topology/` は対象にしていない）。純粋な関数・フック・API の呼び出し・定数は `src/` 直下の小さなモジュールに置く（`auditFormat.ts`・`complianceFix.ts`・`tagText.ts`・`fileDownload.ts`（ダウンロード）・`maintenanceActive.ts`（`useMaintenanceActive`・`windowFor`）・`review.ts`・`baseline.ts` など）。部品の型は、部品のファイルから `export type` で再公開してよい
- **モーダルの決まり**: ダイアログの本体（`.modal`）には `src/useModal.ts` の `useModalA11y(onClose, busy)` が返す ref を付ける（フックを呼べない所＝ページの中で条件付きに出すものは `components/ModalDialog.tsx`）。Esc で閉じる（一番手前のモーダルだけ。保存・送信・削除の通信中は、**Esc・背景のクリック・「キャンセル」「閉じる」ボタンのどれでも閉じない**＝`busy` に各画面の `busy`・`saving` を渡す。通信中に閉じるとエラーや結果が見えなくなるため。「キャンセル」「閉じる」ボタンは各モーダルが `disabled={busy}` にする。変換中の Esc と、中の部品が自分で使った Esc（`preventDefault` 済み。タグの名前変更の入力欄など）では閉じない）・開いたとき中の最初の操作できる要素へフォーカス・Tab / Shift+Tab が中で回る（radio はグループで 1 つ、`details > summary`・`contenteditable` も数える）・閉じたら開く前の要素へフォーカスを戻す・`role="dialog"`／`aria-modal`／`aria-labelledby`（`.modal-title` の id。`aria-label` を書いたものはそちらを名前にする）を補う。背景（`.modal-overlay`）のクリックで閉じる動きも `useModalA11y` が持つ（overlay に `onClick` は書かない。`busy` の間は閉じない。**背景の上で押して、背景の上で離したときだけ**閉じる＝中の文字をドラッグで選んで背景の上で離しても閉じない）。背景で閉じたくない画面は `useModalA11y(onClose, busy, { backdrop: false })`。確認結果・一度しか出ない値を見せる画面は、`busy` に「閉じさせない状態」も渡す（Esc・背景のクリックの両方が止まる）。CSV 一括登録は、確認結果が出ている間は Esc でも背景のクリックでも閉じず、閉じるのは「閉じる」ボタンだけ（登録が終わった画面では Esc で閉じる。背景のクリックでは閉じない）。API トークン・2 段階認証は、値の表示中は Esc・背景のクリックで閉じず、「控えました」で抜ける。パスワードの変更（`components/PasswordModal.tsx`）も、変更・ログアウトの通信中は閉じない。新しいモーダルを足すときは必ずこの ref を付ける。無操作のログアウトの予告（`idle.tsx` の `alertdialog`）は自前でキーを扱うので対象外で、これが出ている間は Esc・Tab を横取りしない。xterm のターミナルと構成図のキャンバスはモーダルではなく画面なので対象外（`.modal` の外のキー操作には触れない）
- **アクセシビリティの検査（axe）**: `e2e/tests/a11y.spec.ts`（`@axe-core/playwright`）が、ログイン・デバイス管理・ダッシュボード・世代管理・コンプライアンス・通知設定・ユーザー管理・システム状態・ヘルプと、モーダルを開いた状態で、critical・serious の違反が 0 件であることを確かめる。外している規則は `color-contrast`（配色の変更が広く及ぶため）と `link-in-text-block`（文中のリンクを色だけで見分けているため。直すと下線が付いて見た目が変わる）で、`A11Y_REPORT=1` を付けて実行すると、違反の一覧と外した規則の件数を出す（落とさない）。ラベルの無い入力・選択は、`<label htmlFor>` と `id` か `aria-label` で名前を付ける
- 型チェックは 2 つに分けている。全体は `npm run typecheck`（`tsc -b`。CI が実行）、本番のビルド（`npm run build`。Dockerfile・setup.sh）はアプリ側だけ `tsc -b tsconfig.app.json` で、テストや e2e の型エラーでは止まらない。`tsconfig.app.json` はブラウザで動く `src/`（テストを除く。型は `vite/client` だけで、`process`・`Buffer`・`NodeJS.Timeout` は使えない）、`tsconfig.node.json` は Node で動くもの（`vite.config.ts`・`eslint.config.js`・単体テスト・`e2e/`。Node の型あり）。`tsconfig.json` は 2 つを束ねるだけ
- 単体テストで確かめるもの: 画面を介さずに結果が決まる関数（エラーの文の組み立て・権限の判定・日時・サイズの整形・タグの正規化と入力の確定の規則・構成図の API と画面の形の変換・コンプライアンスの例外の正規表現・ヘルプの項目と App.tsx・backend の権限・ドキュメントの見出しとの整合）と、入力の規則を持つ部品（`TagInput`・`TagSelector`。API はモック）。テスト用に関数を取り出すときは、動きを変えずに `src/` 直下の小さなモジュールへ移す（ページ・部品のファイルからは `export` しない）
- e2e（Playwright）で確かめるもの: 画面の流れ（ログイン・権限による表示の違い・各画面の操作・ダウンロード・WebSocket・CSP）。backend との結合や、ブラウザの実際の動きが要るもの。単体テストは `e2e/` を拾わない（`vite.config.ts` の `test.include`）
- 単体テストの日時はタイムゾーンを `Asia/Tokyo` に固定して実行する（`vite.config.ts` の `test.env`）。テストの名前・コメントは日本語、例に使う名前は汎用的なもの（機器名は `sw-01`、IP は文書用の 192.0.2.0/24 など）

画面テスト（Playwright。`frontend/e2e/`）: backend を SQLite で起動し、初期データ（`e2e/seed.py`）を入れてから Chromium で操作します（全画面を開けるか・左ペインの大項目の開閉・ログイン・権限・グループ・世代管理（2 世代・別の機器との比較、コンフィグの保存、変更へのコメント）・変更の確認（一覧 → 確認済み → 世代管理のバッジ・ダッシュボード）・基準の世代（基準にする → バッジ・ずれのタブ・ダッシュボード → 最新を基準にする → 解除）・コンプライアンスの例外とルール集・直し方・構成図の編集と書き出し・監査ログの CSV・認証情報プロファイルの割り当てなど）。
`csp` プロジェクト（`e2e/tests/csp.spec.ts`）だけは、本番ビルド（`dist/e2e-csp`）を本番の nginx と同じ CSP（`nginx/csp.inc` から読み取る）を付けて配信し（`e2e/vite.csp.config.ts`。4173 番）、全画面・構成図の書き出しと印刷・CSV のダウンロード・WebSocket が CSP に止められないこと、外部から何も読み込まないことを確かめます（開発サーバーはホットリロード用のインラインのスクリプトを使うため、本番と同じ CSP では確認できません）。

```bash
cd frontend
npx playwright install chromium   # 初回のみ
PYTHON=python3 npm run e2e         # backend の依存パッケージが入った Python を指定
```

GitHub に push すると、GitHub Actions（`.github/workflows/ci.yml`）が自動で次を実行します（結果はリポジトリの「Actions」タブで確認）:

- backend: ロックファイルが `requirements*.in` と合っているかの確認（`scripts/lock_deps.sh --check`）、ruff、導入・運用スクリプトの構文検査（`bash -n scripts/*.sh scripts/lib/*.sh`）、pytest（Python 3.12。`tests/test_os_scripts.py` が、偽の os-release と偽のコマンドで AlmaLinux・Ubuntu の分岐を確かめます。`tests/test_setup_script.py` は `setup.sh` を最初から最後まで走らせます。一時ディレクトリの中に導入先を作り、PATH の先頭に置いた偽のコマンド（sudo・dnf・apt-get・git・podman・podman-compose・firewall-cmd・ufw・systemctl・curl など。呼び出しを記録するだけ）で、AlmaLinux 10・Ubuntu 24.04 のそれぞれについて、初回（パッケージの導入・`.env` の作成とキー・ポート開放・ビルドと起動・自動起動・最後の確認）、更新（`.env` が 1 バイトも変わらない・`git pull`・再ビルドとコンテナの再作成・`setup.sh` が変わったときのやり直し）、途中の失敗（ビルド・起動の失敗で 0 以外で終わり、後の手順を呼ばない）、対象外の OS で止まること（dnf があっても）、`.env` の書き方（末尾の改行なし・CRLF・引用符つきのポート・`=` `#` `$` を含む値）でも更新で 1 バイトも変わらないこと、末尾に改行が無い古い `.env` に足りないキーが別の行として足されること、バックアップを `.env` の変更より前に取ること、`endfield-news-bot`・crontab・`python3-pip` に触れないこと、`rm -rf`・`podman system prune`・`volume rm`・`down -v`・パッケージの削除のような消す操作を呼ばないことを、記録から確かめます。偽の sudo は、`/opt`・`/etc`・`/root`・`/var`・`/usr`・`/run`・`/sys` など一時ディレクトリの外のパスが引数のどこかに含まれる呼び出しを実行せずに落とすので、実際のサーバーの設定には触れません。実機の動作の確認ではありません。アプリを root 以外で動かす変更（#38）は、偽の `podman volume`・`find`（所有者の検査）・`chown` で、root の持ち物のボリュームの所有者を作り直しの前に uid 10001 へ合わせること・2 回目は何もしないこと・途中の失敗で作り直さずに止まること・初回の起動で作られたボリュームも確かめること・`certs-outbound/` の CA に読む権限を付けること・コンテナの uid の確認を、`tests/test_restore_script.py` は戻したボリュームの所有者を合わせることを確かめます）
- frontend: `npm ci` → リンター（ESLint）→ 単体テスト（Vitest）→ 型チェック（tsc。テストと設定ファイルも含む）→ 本番ビルド（vite build）（Node.js 22）
- nginx: `frontend/Dockerfile` と同じ nginx のイメージか、脆弱性の修正版（`NGINX_MIN`、今は 1.30.7）以上かを確かめ、設定を読み込み（`nginx -t`）、HTTPS（本番と同じく `no-new-privileges` 付き）・HTTP のそれぞれで起動して、CSP・HSTS などのヘッダーが付くこと（HSTS は HTTPS のときだけ）を確かめます
- backend-image: backend のイメージを docker でビルドし、本番と同じ制限（`--cap-drop ALL`・`no-new-privileges`）で uid・gid 10001 で動くこと、ボリュームの置き場所・HOME・`/tmp` に書けてソースには書けないこと、新しい名前付きボリュームに Git のリポジトリを作れること、ケーパビリティなしで非特権の ICMP（`net.ipv4.ping_group_range`）の Ping を送れることを確かめます（本番は Podman なので、Podman での確認は実機で行います）
- e2e: 画面テスト（`csp` プロジェクトを含む。失敗したときはレポートとスクリーンショットを Artifacts に保存）

あわせて `.github/workflows/audit.yml` が、依存パッケージの既知の脆弱性を確認します（push のたびと毎週月曜。backend は `pip-audit` でロックファイルに書かれた版をそのまま検査、frontend は `npm audit --omit=dev --audit-level=high`）。同じワークフローの `image-scan` は、本番のイメージを Trivy（版とハッシュを固定）で検査します（OS のパッケージ・nginx など、ロックファイルの外にあるもの）。ここでビルドする backend・frontend は、修正版が出ている HIGH 以上の脆弱性があれば失敗します（土台の系列が古ければ Dockerfile のタグを上げます）。公式のイメージをそのまま使う PostgreSQL・Redis は、こちらでは直せないので結果を表示するだけです（公式が作り直したら `setup.sh` で取り直します）。`deps-smoke` は、本番と同じく `requirements.txt`（ロックファイル）だけを入れた環境で API・worker を読み込み、Redis へタスクを登録できるかを確かめます（テストのジョブは開発用パッケージも入れるため、本番にだけ無いパッケージへの依存を見逃すことがあるため。ロックファイルは「宣言されていない依存」の不具合もそのまま固定してしまうので、ロックを更新したときの確認として残しています）。

### 依存パッケージの更新（ロックファイル）

backend の依存は、人が編集する `backend/requirements.in`（直接使うパッケージ。`==` で固定）と、そこから生成するロックファイル `backend/requirements.txt`（間接的な依存も含めて全部の版とハッシュを固定）に分けています。本番のイメージは `pip install --require-hashes -r requirements.txt` で入れるので、再ビルドしても版が変わらず、ロックに無いパッケージや中身の違うファイルは入りません。開発・テスト用は `requirements-dev.in` → `requirements-dev.txt`（本番の依存も同じ版で含む）です。**ロックファイルは手で編集しないでください**（CI が検出して失敗します）。

生成には [uv](https://docs.astral.sh/uv/) を使います（`pip install uv==0.11.32`。CI と同じ版）。本番のコンテナ（`python:3.12-slim`）と同じ Python 3.12 向けに、OS を問わない形で解決するので、手元の Python の版や OS は問いません。

```bash
# パッケージを追加・版を変える: backend/requirements.in（開発用は requirements-dev.in）を編集してから
bash scripts/lock_deps.sh                  # 変えたところだけロックに反映（ほかの版はそのまま）

# 間接的な依存だけを上げる（pip-audit で脆弱性が見つかったときなど）
bash scripts/lock_deps.sh -P パッケージ名

# .in で固定していない間接的な依存をすべて新しい版にする（影響が大きいので、上げたら下の確認を必ず行う）
bash scripts/lock_deps.sh --upgrade

# ロックが .in と合っているかの確認（CI と同じ）
bash scripts/lock_deps.sh --check
```

- 更新したら、`pip install --require-hashes -r backend/requirements-dev.txt` で入れて pytest を実行し、差分（`git diff backend/requirements*.txt`）を確認して `.in` と一緒にコミットしてください。push 後は CI の `deps-smoke` で本番の依存だけでの起動も確かめられます
- 意図して固定しているもの（`requirements.in` のコメント参照。消さないこと）: kombu 5.6.2（5.7.0 は依存の宣言漏れで本番の worker が Redis に接続できない）、paramiko 3.5.1（5 系は ssh-rsa を廃止し古い機器へ接続できなくなる）
- 本番の Python を 3.13 などに上げるときは、`scripts/lock_deps.sh` の `--python-version` を変えてロックを生成し直してください

### 依存の更新の通知（Dependabot）

**実際に PR が来るのは、主に GitHub Actions と npm です**（イメージは、下に書くとおり、タグの形と除外のためほとんど来ません）。

`.github/dependabot.yml` で、GitHub の Dependabot が週 1 回（月曜 9 時。日本時間）、更新を **プルリクエスト（PR）で知らせます**（自動では取り込みません）。対象は、土台のイメージ（`backend/Dockerfile` の python、`frontend/Dockerfile` の node・nginx、`docker-compose.yml`・`docker-compose.prod.yml` の postgres・redis）、GitHub Actions（`.github/workflows/` の `uses:`）、npm（`frontend/`）です。ecosystem ごとに PR は 3 件までで、マイナー・パッチはまとめて 1 本の PR になります。

- **提案させないもの**: nginx のマイナー・メジャー（`1.30-alpine` のように 2 段のタグは段数が保たれるため、パッチの PR は出ず、nginx の PR も実質来ません。安定版の切り替え 1.30 → 1.32 は年 1 回ほど手で行います）、node・postgres・redis のメジャー版（PostgreSQL は上げるとデータの移行が要ります）、python のメジャー・マイナー版（3.12 → 3.13。依存のロックと CI を 3.12 に固定しているため）
- **postgres・redis・node・python は、実際には PR がほとんど来ません**: タグが `16-alpine` のようにメジャー（python は `3.12`）までの形で、メジャー（python はマイナーも）を除外しているためです。同じタグの中身の更新は `setup.sh` の取り直しで入り、古さは画面「システム状態」の「コンテナのイメージ」で分かります
- **npm のメジャー版は提案させないもの**: `typescript`・`react`・`react-dom`・`@types/react`・`@types/react-dom` のメジャー版（`version-update:semver-major`）は `ignore` に入れています（画面の改修とセットで手で上げます。マイナー・パッチは `groups` の PR に入ります）
- **GitHub Actions はコミットの SHA で固定しています**（`uses: actions/checkout@<40 文字の SHA>  # v7.0.1` の形。タグは付け替えられるため）。Dependabot は SHA と行末の版のコメントをいっしょに更新します。手で上げるときは `git ls-remote https://github.com/actions/<名前> refs/tags/<版>` で SHA を確かめ、コメントの版も合わせてください
- **PR が来たとき**: CI（`ci.yml`・`audit.yml`）が通ったことを確認して取り込みます。取り込んだあと、サーバーで `bash scripts/setup.sh` を実行すると、イメージの取り直しと再ビルドで反映されます。イメージの PR は、Trivy の検査（`image-scan`）が通ることも確認してください
- **nginx の PR（通常は来ません。来た場合）**: `ci.yml` の `IMAGE`（と、`NGINX_MIN` を上げる場合はその値）が `frontend/Dockerfile` と食い違うため、**同じブランチで `ci.yml` を直すまで CI の nginx のジョブが落ちます**。
- **nginx の安定版の切り替え**（1.30 → 1.32 など。年 1 回ほど、手で行います）: 奇数のマイナー版（mainline）は使いません。`frontend/Dockerfile` の `FROM docker.io/library/nginx:1.30-alpine AS prod` と、`.github/workflows/ci.yml` の `IMAGE`・`NGINX_MIN` を **同じコミットで**直し、docs/development.md の「1.30」の記載（上の「テスト」の nginx の説明など）も合わせます。CI の nginx のジョブ（`nginx -t`・ヘッダーの確認）が通ってから取り込み、サーバーで `setup.sh` を実行します。
- **pip は Dependabot の対象にしていません**: ロックファイル（`requirements*.txt`）は uv で生成し、CI が `scripts/lock_deps.sh --check` で `.in` との一致を確かめているため、Dependabot の PR はほぼ確実に CI で落ちます。意図して固定している kombu・paramiko を上げる PR も出てしまいます。pip の更新は、`audit.yml` の `pip-audit`（毎週）で脆弱性を知り、「依存パッケージの更新（ロックファイル）」の手順（`scripts/lock_deps.sh`）で上げます
- **Dependabot の対象外で、手で上げるもの**: `ci.yml` の `IMAGE` と `NGINX_MIN`、`audit.yml` の `services` の `redis:7-alpine`、`ci.yml`・`audit.yml` の `python-version`・`node-version`、uv の版（`pip install uv==…`。`ci.yml`・docs/development.md・`scripts/lock_deps.sh` の `UV_VERSION`）、Trivy の版とハッシュ（`audit.yml` の `TRIVY_VERSION`・`TRIVY_SHA256`）、pip のロック（上記）
- 設定を変えるときは、`dependabot.yml` の `ignore`・`groups` を編集します。GitHub 側で Dependabot version updates が有効になっていないと PR は来ません（リポジトリの Settings → Code security の「Dependabot version updates」）

## スキーマの変更（マイグレーション）

- **大きな表の索引**: 書き込みを止めないよう `CREATE INDEX CONCURRENTLY` で作ります（例: 0052 の収集ログ）。古いトランザクション（長い `pg_dump` など）が残っていると、索引の作成はその終わりまで待ちます（止まったのではなく、待っているだけです。その間 backend は起動の途中のままです）。適用が別の適用と重なってデッドロックになったときは、数秒おいて 3 回までやり直します
- **スキーマを変更するとき**: モデルを変更したら `docker compose exec backend alembic revision --autogenerate -m "説明"` でマイグレーションを作成し、`backend/migrations/versions/` をコミットしてください

## ディレクトリ構成

```
netconfig-manager/
├── .github/workflows/ci.yml     # GitHub Actions（テスト・ビルドの自動実行）
├── .github/workflows/audit.yml  # GitHub Actions（依存パッケージの脆弱性の確認。毎週も実行）
├── .github/dependabot.yml       # Dependabot（イメージ・Actions・npm の更新を PR で通知。毎週。pip は対象外）
├── docker-compose.yml           # 開発用
├── docker-compose.prod.yml      # 本番用（nginx 配信）
├── .env.example
├── CHANGELOG.md                 # 版ごとの変更の記録（追加・変更・修正・セキュリティ・更新時の注意。版を上げるコミットで足す）
├── README.md                    # 入口（概要・アーキテクチャ・ドキュメントの案内）
├── LICENSE                      # MIT License
├── docs/                        # 詳しいドキュメント（README から案内）
│   ├── setup.md                 # 導入と更新（セットアップ・プロキシ環境・Ubuntu・HTTPS・RHEL 10 本番設定）
│   ├── configuration.md         # 設定（環境変数・外部への接続）
│   ├── operations.md            # 運用（バックアップ・システム状態・監視・監査ログの転送・調査用のログ・暗号鍵の入れ替え）
│   ├── features.md              # 機能（機器・収集・通知・ヘルプ・世代管理など）
│   ├── security.md              # 権限とセキュリティ（監査ログ・RBAC・API トークン）
│   ├── monitoring/              # 外部の監視システム（Zabbix 7.0・Prometheus）の設定の例と手順（テストで /api/metrics の名前と突き合わせる）
│   └── development.md           # 開発（開発用の起動・テスト・ディレクトリ構成）
├── certs/                       # HTTPS の証明書（import_cert.sh で配置。Git 管理外）
├── certs-outbound/              # 外部への接続で追加で信頼する CA（OUTBOUND_CA_FILE。Git 管理外。README.md だけ管理）
├── scripts/
│   ├── lib/os.sh                # OS の判定と、OS ごとに違う操作（パッケージ・ファイアウォールなど。AlmaLinux / Ubuntu）
│   ├── lib/proxy.sh             # 外部への通信のプロキシ・追加の CA（setup.sh・check_env.sh・import_cert.sh が読む。伏せ字・sudo への受け渡し）
│   ├── lib/compose.sh           # コンテナのビルドと作り直し（setup.sh・import_cert.sh・restore.sh が共通で使う）。アプリの利用者（uid 10001）とボリュームの所有者の確認・移行
│   ├── setup.sh                 # 自動セットアップ・更新
│   ├── check_env.sh             # 導入前チェック
│   ├── import_cert.sh           # HTTPS 化（証明書の取り込み）
│   ├── lock_deps.sh             # backend の依存のロックファイルの生成・確認（uv）
│   ├── backup.sh                # バックアップ（setup.sh が root 所有の写し＝/usr/local/libexec/netconfig-manager/ を毎日実行するよう登録）・サーバー外へのコピー・結果の報告
│   ├── restore.sh               # バックアップからの復元
│   └── collect_logs.sh          # 調査用のログをまとめる（起動しない・動きがおかしいとき）
├── backend/
│   ├── Dockerfile
│   ├── build-ca/                # ビルド用の追加の CA の写し（setup.sh が certs-outbound/ から置く。Git 管理外。README.md だけ管理）
│   ├── requirements.in          # 依存パッケージ（直接使うもの。人が編集する）
│   ├── requirements.txt         # ロックファイル（全部の版とハッシュ。lock_deps.sh で生成し、手で編集しない）
│   ├── requirements-dev.in      # テスト用の依存パッケージ
│   ├── requirements-dev.txt     # テスト用のロックファイル（本番の依存も同じ版で含む）
│   ├── requirements-ci-tools.in # CI の道具（pip-audit・uv）
│   ├── requirements-ci-tools.txt # CI の道具のロックファイル（ハッシュ付き。CI が別の venv に --require-hashes で入れる）
│   ├── alembic.ini              # DBマイグレーション設定
│   ├── migrations/versions/     # マイグレーション
│   ├── tests/                   # pytest
│   ├── ruff.toml                # リンター（ruff）の設定
│   └── app/
│       ├── main.py              # FastAPI エントリーポイント・起動時の移行処理
│       ├── worker.py            # Celery タスク定義（収集・スケジュール実行・定期コンプライアンスチェック・モニタリングの定期取得・コマンド実行の機器 1 台ぶん）
│       ├── tools/
│       │   ├── api_list.py      # API の一覧を表示（本番で /docs を出さないため。podman exec で実行）
│       │   ├── backup_report.py # バックアップの結果をアプリに記録（backup.sh・setup.sh が podman exec で実行）
│       │   ├── image_report.py  # コンテナのイメージの作成日時をアプリに記録（setup.sh が podman exec で実行）
│       │   ├── encrypt_recordings.py  # 既存の平文のターミナル記録を暗号化（podman exec で実行）
│       │   ├── rotate_key.py    # 暗号鍵の入れ替え: 古い鍵（DEVICE_ENCRYPTION_KEY_OLD）のデータを今の鍵で暗号化し直す（podman exec で実行）
│       │   ├── reset_admin.py   # 管理者がログインできなくなったときの復旧: パスワードの設定し直し・2 段階認証の解除・ログインの制限の解除（podman exec で実行）
│       │   ├── wait_for_db.py   # worker・beat の起動時に、DB のマイグレーションの完了を待つ（Celery の起動のシグナルから呼ぶ。上限 STARTUP_DB_WAIT_SEC）
│       │   ├── verify_audit.py  # 監査ログのハッシュの連鎖を確かめる（読むだけ。podman exec で実行）
│       │   └── selfcheck.py     # 更新後の自己診断（worker・スケジューラーが動くか。setup.sh が実行）
│       ├── core/
│       │   ├── api_docs.py      # API の一覧（DOCS_ENABLED のときの /docs・/openapi.json。外部のスクリプトを使わない）
│       │   ├── config.py        # 設定
│       │   ├── database.py      # DB セッション
│       │   ├── security.py      # パスワードハッシュ・JWT（2 段階認証の途中の印を含む）
│       │   ├── totp.py          # 2 段階認証のワンタイムパスワード（RFC 6238）・予備コード・QR コード
│       │   ├── permissions.py   # ロールと権限の定義（RBAC）
│       │   ├── crypto.py        # 機器パスワード暗号化（暗号化は今の鍵、復号は今の鍵 → 古い鍵の順）
│       │   ├── csv_export.py    # CSV 出力の共通処理（監査ログ・アクティビティ）・ダウンロードのファイル名
│       │   ├── outbound.py      # 外部への HTTPS の共通部品（プロキシ・NO_PROXY・追加の CA・失敗の文・伏せ字・接続の確認）
│       │   ├── safe_regex.py    # 利用者が入力する正規表現の読み込みの重さの確認（別のプロセスで測る）とコンパイル（無視する行・コンプライアンス・検索で共通）
│       │   ├── ssh_hostkeys.py  # SSH ホスト鍵検証（踏み台ごとの記録・以前の記録の引き継ぎ・TOFU の記録をためる）
│       │   ├── ssh_keys.py      # SSH 秘密鍵の読み込み（機器・踏み台共通）
│       │   ├── ssh_jump.py      # 踏み台経由の接続
│       │   └── migrate.py       # 起動時のDBマイグレーション
│       ├── models/
│       │   ├── __init__.py      # モデル登録
│       │   ├── base.py
│       │   ├── device.py        # Device / DeviceGroup / Tag / DeviceTag / JumpHost / CredentialProfile / ConfigSnapshot / ConfigComment / CollectLog / Schedule
│       │   ├── topology.py      # TopologyMap（構成図）
│       │   ├── compliance.py    # ComplianceRule / ComplianceResult / ComplianceException
│       │   ├── ignore_rule.py   # ConfigIgnoreRule（収集時に無視する行の正規表現。機種・機器ごと）
│       │   ├── maintenance.py   # MaintenanceWindow（メンテナンス時間帯。対象・1 回だけ／毎週／毎月の期間）
│       │   ├── command_run.py   # CommandRun / CommandResult（コマンド実行の実行と、機器ごとの結果。出力は暗号化）
│       │   ├── api_token.py     # ApiToken（API トークン。値はハッシュだけ保存）
│       │   ├── activity.py      # ActivityLog（システムで起きたこと）
│       │   ├── audit.py         # AuditLog（操作履歴。ハッシュの連鎖の列を含む）/ AuditChainState（連鎖・syslog の転送の状態）/ TerminalSession（ターミナルの記録）
│       │   ├── mail.py          # MailServer（メール通知の送信設定。SMTP・OAuth 2.0）
│       │   ├── notification.py  # UserGroup / UserGroupMember / NotificationSetting（通知）
│       │   ├── ping.py          # PingTarget（Ping監視で追加した IP）・PingMonitor / PingResult（常時監視の対象と結果）
│       │   ├── monitoring.py    # SnmpSetting / MonInterface / IfSample / FwRuleHit / FwHitStatus（モニタリング）
│       │   ├── vuln.py          # VulnAdvisory / VulnMatch / EolDate / VulnSource（脆弱性・サポート終了日）
│       │   └── user.py          # User
│       ├── api/
│       │   ├── deps.py          # 認証・権限チェック（require。API トークンの検証・範囲の判定・require_session）
│       │   ├── token_policy.py  # API トークンで呼べる API の一覧（既定は不可）
│       │   ├── auth.py          # ログイン・パスワード変更
│       │   ├── api_tokens.py    # API トークンの発行・一覧・失効（本人。ログインのセッションからだけ）
│       │   ├── devices.py       # デバイス CRUD + 収集トリガー + CSV 一括登録
│       │   ├── device_groups.py # 機器のグループ CRUD・所属の一括変更
│       │   ├── jump_hosts.py    # 踏み台サーバ CRUD + 接続テスト
│       │   ├── credential_profiles.py # 認証情報プロファイル CRUD（複数の機器で共有するアカウント）
│       │   ├── configs.py       # 履歴・差分・別の機器との比較・ダウンロード・横断検索 API
│       │   ├── config_comments.py # 世代へのコメント（作業内容のメモ）の API
│       │   ├── config_reviews.py # 変更の確認（確認済み・想定外）の API・未確認の変更の一覧
│       │   ├── config_baselines.py # 基準の世代（ベースライン）の指定・解除・ずれの一覧
│       │   ├── tasks.py         # 収集タスクの状態確認
│       │   ├── users.py         # ユーザー管理（管理者のみ。強制ログアウト・API トークンの一覧と全失効・最終ログインと未使用の印を含む）
│       │   ├── terminal.py      # WebSocket SSH ターミナル（接続中の一覧を持ち、強制ログアウト・ロール変更・パスワード変更・ログアウトで切断。Ping監視の WebSocket も同じ一覧）
│       │   ├── topology.py      # 構成図 CRUD・機器の収集状態
│       │   ├── compliance.py    # コンプライアンスのルール・結果・例外・テンプレート（直し方・根拠・分野を含む）
│       │   ├── ignore_rules.py  # 収集時に無視する行のルール CRUD・保存前に試す（管理者のみ）
│       │   ├── maintenance.py   # メンテナンス時間帯の CRUD・いま実施中の時間帯（閲覧は全員・登録はオペレーター以上）
│       │   ├── commands.py      # コマンド実行（表示コマンドの一括実行）の作成・進み具合・結果・書き出し・入力中の検証
│       │   ├── activity.py      # アクティビティログの閲覧
│       │   ├── audit.py         # 監査ログの閲覧・CSV 出力（管理者のみ）
│       │   ├── mail.py          # メールサーバーの設定・テストメール・Google アカウントの同意
│       │   ├── notifications.py # 通知設定（自分）・ユーザーグループ・通知先の確認
│       │   ├── ping.py          # Ping監視の対象 CRUD・WebSocket で結果を配信・常時監視の登録 / 状態 / 推移
│       │   ├── system.py        # システムの状態（worker・スケジューラーの稼働など）
│       │   ├── metrics.py       # 外部の監視システム向けの出力 GET /api/metrics（Prometheus 形式。専用のトークンで認証。METRICS_ENABLED のときだけ有効）
│       │   ├── dashboard.py     # ダッシュボードの要約（収集状況・直近の変更・違反・次のスケジュール）
│       │   ├── monitoring.py    # モニタリング（SNMP 設定・帯域・FW ヒット数。MONITORING_ENABLED のときだけ有効）
│       │   ├── vulns.py         # 脆弱性・サポート期限（要約・一覧・機器別・確認済み・サポート終了日の手入力・いま取得。VULN_ENABLED のときだけ有効）
│       │   └── schedules.py     # スケジュール CRUD
│       └── services/
│           ├── config_service.py # 対応プラットフォーム（PLATFORMS）・Netmiko での収集・GitPython
│           ├── compliance.py    # コンプライアンスの評価エンジン（例外の適用を含む）
│           ├── compliance_templates/ # ルールのひな形（機種ごとのファイル。合格・違反の例を添える。_base.py が作り方・分野・根拠の決まり）
│           ├── ignore_rules.py  # 無視する行の適用（時間切れ付き）・ルールの読み込み・試す
│           ├── maintenance.py   # メンテナンス時間帯の判定（期間・対象。夏時間でも壁時計どおり）。通知を止めるのは notify.py・ping_monitor.py
│           ├── command_run.py   # コマンド実行: 送れるコマンドの検証（機種ごとの許可リスト）・出力の上限・同じ出力のまとめ・保持期間の掃除
│           ├── baseline.py      # 基準の世代と最新のコンフィグのずれ（追加・削除の行数）の計算
│           ├── collect_state.py # 収集の進み具合（待ち・収集中・再試行待ち）を Redis に置く。最後の収集の結果の読み取り・古い収集ログの削除
│           ├── device_lock.py   # 機器ごとのロック（同じ機器への SSH 処理を 1 つずつ）の延長・途中で外れたことの検出
│           ├── hostkeys.py      # TOFU で新しく登録した SSH ホスト鍵をアクティビティ・監査ログに残す
│           ├── config_export.py # 最新コンフィグの一括ダウンロード（ZIP。一時ファイルに作る・同時実行と大きさの上限・ファイル名の無害化）
│           ├── config_redact.py # 閲覧者へ返すコンフィグの伏せ字（ログインのパスワード・ハッシュ。機種ごとの規則・本文・差分・違反箇所）
│           ├── overview.py      # ダッシュボードと /api/metrics が共通で使う集計（最新の収集結果・違反・保存し忘れ）
│           ├── metrics.py       # /api/metrics の集計と書式（Prometheus の text 形式。結果を 15 秒覚える）
│           ├── config_search.py # コンフィグの横断検索（最新コンフィグを1行ずつ照合、時間制限つき。CSV 用に全行も返す）
│           ├── inventory.py     # 機器台帳の自動取得（機種ごとのコマンドと show version などの読み取り）
│           ├── startup_check.py # 保存し忘れの検出（startup-config と running-config の比較）
│           ├── device_import.py # 機器の CSV 一括登録（文字コードの判別・列の対応・行ごとの検証）
│           ├── device_tags.py   # 機器のタグ（正規化・付け外し・付いていないタグの掃除・同時に作っても壊れない作り）
│           ├── activity.py      # アクティビティログの記録とイベントの一覧
│           ├── audit.py         # 操作履歴の記録・ターミナルの記録（asciicast とテキスト）・保持期間
│           ├── audit_chain.py   # 監査ログのハッシュの連鎖（改ざん検知）・syslog への転送・連鎖の検証・保持期間の削除とアンカー
│           ├── terminal_text.py # ターミナルの画面出力を読めるテキストに直す（制御文字・打ち直しの跡を除く）
│           ├── terminal_end.py  # ターミナルの終了の理由の種類（定数・表示名・例外や切断のコードからの判定）
│           ├── login_limit.py   # ログインの失敗回数の制限（Redis。不正な API トークンも接続元の回数に数える）
│           ├── sessions.py      # 本人のログアウトで失効させたトークンの記録（Redis。キーの期限はトークンの残りの有効期間）
│           ├── idle.py          # 無操作でのログアウト（ログインごとの最後の操作の時刻を Redis に持つ。WebSocket の定期の確認）
│           ├── user_activity.py # ユーザーの最終ログインの記録と、使われていないアカウントの判定
│           ├── api_tokens.py    # API トークンの生成・照合（SHA-256）・失効・最後に使った日時・掃除
│           ├── system.py        # システムの状態の確認と、異常の検出・通知（ウォッチドッグ）
│           ├── key_rotation.py  # 暗号鍵の入れ替え（暗号化した列・ターミナルの記録を今の鍵で暗号化し直す。ロック・件数の記録）
│           ├── mail.py          # メールの組み立て・SMTP での送信・OAuth 2.0 のトークン（Microsoft 365・Google）
│           ├── notify.py        # 通知（変更・違反・収集失敗・機器情報・Ping監視）の宛先の決定・Discord / Slack / Teams・メールへの送信（Teams の URL の検査・Adaptive Card もここ）
│           ├── report.py        # 定期レポート（週次・月次）の集計・本文・送る日の判定・二重送信の防止（report_sends）
│           ├── ping.py          # ICMP 送信（icmplib）・名前解決・一定間隔の実行
│           ├── git_export.py    # コンフィグ履歴を外部 Git（GitLab / Gitea）へ push（書き出し用のリポジトリの更新・認証・失敗の説明）
│           ├── config_history.py # コンフィグ履歴の大きさ・世代の数の測定（worker→Redis）と、週 1 回の git gc（収集と同じ機器ごとのロック・時間切れ）
│           ├── ping_monitor.py  # Ping監視の常時監視（worker から実行。結果の記録・応答なし / 復旧の判定・推移の集計）
│           ├── monitoring.py    # SNMP（pysnmp）での帯域の取得・bps の計算・記録の保存と削除
│           ├── fw_hits.py       # FW ルールのヒット数の取得と読み取り（PAN-OS・FortiGate）
│           ├── vuln_fetch.py    # 脆弱性・サポート終了日の外部からの取得（宛先の許可リスト・上限・条件つき GET・XML・Fortinet の CSAF の解析。外部へつなぐのはここだけ）
│           ├── vuln_match.py    # OS バージョンの分解（機種ごと）と影響範囲との照合（純粋な関数）
│           ├── vuln_service.py  # 取得の実行と保存・機器との照合と判定の移り変わり・サポート終了日の引き当て
│           ├── profile_access.py # 認証情報プロファイルを誰が編集・使用できるか（所有者とユーザーグループ）
│           └── connection.py    # 接続情報（踏み台含む）の読み出し・認証情報（機器 / プロファイル）の決定
└── frontend/
    ├── Dockerfile               # dev / prod マルチステージ
    ├── build-ca/                # ビルド用の追加の CA の写し（backend と同じ。npm ci・apk upgrade の間だけ使う）
    ├── nginx/                   # 本番用 nginx 設定（HTTP / HTTPS を起動時に自動選択（40-netconfig-tls.sh。HTTPS_REQUIRED=true なら証明書が無い・読めないときに起動を止める）・セキュリティヘッダー。CSP の値は csp.inc）
    ├── package.json
    ├── package-lock.json
    ├── tsconfig.json            # 型チェックの入口（下の 2 つを束ねる。tsc -b）
    ├── tsconfig.app.json        # ブラウザで動く src/（テストを除く。型は vite/client だけ）
    ├── tsconfig.node.json       # Node で動くもの（vite.config.ts・eslint.config.js・単体テスト・e2e/。Node の型あり）
    ├── vite.config.ts           # vite の設定と Vitest の設定（test）
    ├── eslint.config.js         # ESLint（npm run lint）
    ├── e2e/                     # 画面テスト（Playwright の設定・初期データ・テスト。CSP の確認は csp.spec.ts と vite.csp.config.ts）
    └── src/
        ├── main.tsx
        ├── test-setup.ts        # 単体テストの共通の準備（画面と localStorage の後片付け）
        ├── __tests__/           # 単体テスト（Vitest。npm run test）
        ├── App.tsx              # ルーティング・ログインガード・画面の遅延読み込み・左ペインのメニュー（大項目・小項目）
        ├── index.css
        ├── auth.tsx             # ログインユーザー・権限（useAuth / RequirePerm）
        ├── idle.tsx             # 無操作でのログアウト（操作の検知・切れる 1 分前の予告・タブ間の共有・Ping 監視中の印）
        ├── platforms.ts         # 対応プラットフォーム一覧の取得（usePlatforms）
        ├── devicesView.ts       # デバイス管理の一覧の組み立て（絞り込み・グループ別の振り分け・段階表示の割り当て・収集の状態の使い回し。純粋な関数）
        ├── terminalEnd.ts       # ターミナルの終了の理由（種類の表示名・切れたときに画面に出す文）
        ├── auditFormat.ts       # 監査ログ画面の整形（値・日時・サイズ・記録の読み取り）。純粋な関数
        ├── complianceFix.ts     # コンプライアンス画面の直し方・ルールの説明・例外の正規表現。純粋な関数
        ├── tagText.ts           # タグの文字列の規則（正規化・区切り・上限）。TagInput から使う
        ├── dashboardFormat.ts・clockFormat.ts・monitoringFormat.ts・dateTimeFormat.ts・downloadName.ts・baselineDrift.ts # 各画面・部品の整形・判定（純粋な関数）
        ├── api/client.ts        # Axios クライアント・認証
        ├── topology/            # 構成図（React Flow のノード・接続線・保存形式の変換）
        ├── help/                # アプリ内のヘルプの文（types.ts・topics.ts と、大項目ごとの content/。画面を足したら項目も足す）
        ├── components/
        │   ├── CsvButton.tsx    # CSV・ファイルのダウンロード（監査ログ・アクティビティ・世代管理）
        │   ├── ConfigExportModal.tsx # 最新のコンフィグをまとめて保存（ZIP）。対象（すべて・グループ・機器）を選ぶ
        │   ├── DeviceCard.tsx   # デバイス管理の機器のカード（memo。親は props を安定させて渡す）
        │   ├── DeviceImportModal.tsx # 機器の CSV 一括登録（内容の確認 → 登録）
        │   ├── TagInput.tsx     # タグの入力（Enter・カンマで確定するチップ・既存のタグの候補・貼り付け）
        │   ├── MaintenanceActive.tsx # 実施中のメンテナンス時間帯の取得・ダッシュボードの印
        │   ├── MailServerTab.tsx # 通知設定の「メールサーバー」（SMTP Auth・OAuth 2.0 の設定・テストメール）
        │   ├── BaselineModal.tsx # 基準にする・解除するモーダル・「基準」のバッジ（世代管理・変更の確認で共通）
        │   ├── StartupDiffModal.tsx # 保存されていない変更（startup → running の差分）のモーダル
        │   ├── MfaModal.tsx     # 2 段階認証の設定（QR コード・確認・予備コード・解除）
        │   ├── PasswordModal.tsx # パスワードの変更・すべての端末からログアウト（通信中は閉じない）
        │   ├── HelpLink.tsx     # 画面の見出しの横の「?」（その画面のヘルプの項目へ）
        │   ├── FirstPasswordChange.tsx # 最初のログインでのパスワードの変更（変更が済むまで、この画面だけを出す）
        │   ├── ApiTokenModal.tsx # API トークンの一覧・発行（値は発行直後に 1 回だけ表示）・失効
        │   └── ReviewModal.tsx  # 変更の確認のモーダル・状態のバッジ（変更の確認・世代管理で共通）
        └── pages/
            ├── HelpPage.tsx     # ヘルプ（項目の一覧・検索・本文・ドキュメントへの案内）
            ├── LoginPage.tsx    # ログイン（2 段階認証の確認コードの入力を含む）
            ├── DevicesPage.tsx  # デバイス管理
            ├── JumpHostsPage.tsx # 踏み台サーバ
            ├── CredentialProfilesPage.tsx # 認証情報プロファイル
            ├── CollectPage.tsx  # コンフィグ収集
            ├── CommandsPage.tsx # コマンド実行（機器の選択・コマンド入力と検証・進み具合・機器ごと / 同じ出力ごとの結果・保存・過去の実行）
            ├── HistoryPage.tsx  # 世代管理・差分・別の機器との比較・ダウンロード・変更へのコメント・確認のバッジ・基準の世代
            ├── ReviewsPage.tsx  # 変更の確認（変更の一覧・確認済み / 想定外を付ける / 基準からのずれ。タブで機能を足せる構成）
            ├── TerminalPage.tsx # SSH ターミナル
            ├── SchedulePage.tsx # スケジュール
            ├── TopologyPage.tsx # 構成図
            ├── CompliancePage.tsx # コンプライアンス
            ├── IgnoreRulesPage.tsx # 無視する行（機種・機器ごとの正規表現・試す。管理者のみ）
            ├── ActivityPage.tsx # アクティビティ（システムで起きたこと）
            ├── AuditPage.tsx    # 監査ログ（操作履歴・ターミナルの記録の再生）
            ├── PingPage.tsx     # Ping監視（deadman 風。リアルタイム / 常時監視のタブ）
            ├── PingMonitorPanel.tsx # Ping監視の常時監視（対象の追加・状態・推移のグラフ）
            ├── SystemPage.tsx   # システム状態（worker・スケジューラー・収集の状況・ディスク・証明書・外部への接続）
            ├── DashboardPage.tsx # ダッシュボード（ログイン後の最初の画面）
            ├── SearchPage.tsx   # コンフィグ検索（全機器の最新コンフィグ・過去の世代の横断検索・機種での絞り込み・CSV 出力）
            ├── MonitoringPage.tsx # モニタリング（帯域のグラフ・FW ルールのヒット数・SNMP 設定）※試験導入
            ├── VulnsPage.tsx    # 脆弱性・サポート期限（一覧・機器別・サポート期限の手入力・判定できない機器）
            ├── NotificationsPage.tsx # 通知設定（自分・ユーザーグループ）
            ├── MaintenancePage.tsx # メンテナンス時間帯（一覧・追加・編集。計画作業中の通知を止める）
            └── UsersPage.tsx    # ユーザー管理（API トークンの数・全失効・最終ログインと未使用の印を含む）
```
