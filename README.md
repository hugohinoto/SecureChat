# SecureChat

プライバシーを重視したブラウザー向けチャットアプリです。招待コード制で一般公開する正式リリースに向けて、実機検証・運用整備・規約整備を進めています。正式リリースの判定条件を満たすまでは、下記の既知の制限を前提に利用してください。

> [!WARNING]
> **SecureChat v0.6.0 / Crypto Protocol v2 — 段階移行中（optional）です。** `wrangler.jsonc` の `SECURECHAT_CRYPTO_V2_ENABLED` は `false` のまま、`SECURECHAT_CRYPTO_V2_MODE` は `optional` で、v2 APIを有効化しつつv1送信も許可しています。準備できた会話だけv2へ移行し、前方秘匿性はまだ保証済みではありません。独立レビュー、複数ユーザー・複数端末E2E試験、復旧/失効試験、X25519低位点・全ゼロDH入力の拒否確認が未完了です。連絡先招待の状態を提供するサーバーを信頼する設計であり、悪意あるサーバーによる初回鍵差し替えを防ぐものではありません。安全性を保証するものではなく、機密情報の送信には慎重に扱ってください。

## Cloudflare構成（新しいデプロイ先）

- **Cloudflare Workers**：HTTP APIと静的フロントエンドの配信
- **Cloudflare Durable Objects（SQLite）**：WebSocketの共通ルーム中継
- **Cloudflare D1**：ユーザーとセッションの保存
- **GitHub**：ソースコード管理とデプロイ連携

Render/PostgreSQLの代わりにCloudflare内で完結する構成です。CloudflareへのデプロイにはCloudflareアカウントでの初回リソース作成・Git連携が必要です。

## 現在実装済み

- **リリースバージョン: SecureChat v0.6.0**
- **暗号プロトコル: v1互換経路とCrypto Protocol v2（Olm / Megolm）の段階移行中（optional）**
- チャット・SecureDrop・管理・バグ報告の画面は日本語/英語に対応。画面内の言語選択はブラウザーに保存され、日本語を初期設定とする
- `wrangler.jsonc` の `SECURECHAT_CRYPTO_V2_ENABLED` は `false`、`SECURECHAT_CRYPTO_V2_MODE` は `optional`。準備できた会話からV2へ切り替わり、旧v1メッセージは復号互換を維持する。初回のアカウント署名鍵ピン留めは相互OTP連絡先のサーバー側確認に依存するため、悪意あるサーバーによる初回鍵差し替えへの耐性はない。複数端末E2E試験・復旧/失効試験・X25519負のテスト・独立レビューが完了するまで、前方秘匿性を本番で保証済みとは扱わない
- 段階移行用に `SECURECHAT_CRYPTO_V2_MODE`（`off` / `optional` / `required`）を用意。`optional` ではv2 APIを有効化しつつv1送信も許可し、準備できた会話だけv2へ移行する（チャットを止めないため）。`required` で初めてv1送信を拒否する。旧 `SECURECHAT_CRYPTO_V2_ENABLED=true` は従来どおり `required` として扱う。本番は段階移行のため `optional`（v1送信も許可）で運用し、実機確認後に `required` を検討する
- V2候補コードではOlm Double RatchetでMegolmセッション鍵を端末間配送し、1メッセージごとのMegolmセッション更新とサーバー側のセッションID再利用拒否を実装している。ただし、これらは実ブラウザー・複数端末環境での独立検証を通過しておらず、前方秘匿性が保証済みという意味ではない
- SecureDrop（ブラウザー内AES-256-GCM暗号化、受信者アカウント公開鍵へのECDH-P256/HKDF鍵ラップ、送信者署名、gzip圧縮、R2には暗号文のみ保存）
- SecureDropはログイン・相互OTP連絡先・受信者本人の認証を必須化。ダウンロード上限3回はD1の条件付き更新で原子的に管理
- SecureDrop月100クレジット。暗号化後の実測保存容量を10進MB単位で切り上げ（1MB=1クレジット）、翌月への繰越なし
- SecureDrop転送期限は7日以内または日本時間の月末までの早い方。旧月データ/R2オブジェクトはページング・再試行付きCronで削除
- 旧v1の復号互換性

- Liquid Glass風のレスポンシブUI
- Cloudflare Workers API
- D1によるユーザー・セッション管理
- 既存ユーザーが発行する招待コード制の新規登録（24時間有効・1回限り・コード本体は保存せずSHA-256ハッシュのみ保存）
- 招待コードはユーザーごとに有効なものを最大5件まで発行可能
- 5分ごとに期限切れセッション・招待・暗号化メッセージを自動削除
- PBKDF2-HMAC-SHA-256によるパスワードハッシュ化（100,000反復、ユーザーごとのランダムソルト）
- セッショントークンは暗号学的乱数で発行し、D1にはSHA-256ハッシュのみ保存
- HttpOnly / SameSite=Strict Cookie（HTTPSではSecure・__Host- prefix）
- Durable Objects WebSocket Hibernation APIによる共通ルーム
- ログアウト時に該当セッションのWebSocketを切断
- Originチェック、D1共有ストレージによる永続・原子的なIP単位レート制限（15分窓）、基本的なセキュリティヘッダー
- レート制限キーはIPアドレスのSHA-256ダイジェストで保存し、生IPはD1へ保存しない（期限切れカウンターは定期削除）
- D1マイグレーション
- 8桁OTPを使った相互連絡先確認（各コード5分有効・1回限り・最大5回試行）
- OTPはサーバー側のHMAC秘密鍵でハッシュ化し、D1にはコードそのものを保存しない
- HTTPSへのリダイレクトとHSTS

## 既知の制限・未実装

- Crypto v2 / SecureDropの実環境マルチ端末検証・独立監査（実装・単体テストと、本番環境検証は別）
- 端末ストレージ全体が侵害された場合、端末内に保持された過去メッセージ用の復号鍵まで漏えいし得る。前方秘匿性は現在のRatchet/長期鍵の漏えいから過去通信を守るもので、端末の完全侵害や保存済み履歴の窃取を防ぐものではない
- Turnstile等の対話型チャレンジ（現在のボット対策はD1共有レート制限と招待制）
- PQXDH（耐量子鍵交換）と耐量子Ratchet（未実装。設計・ライブラリ選定・独立レビューが必要。現行Crypto v2は古典暗号）
- PQXDH初回鍵交換・定期的な耐量子鍵更新・端末追加を自動化するV2拡張（設計のみ。詳細: [post-quantum-key-exchange-v2.md](docs/post-quantum-key-exchange-v2.md)）
- 端末追加・鍵ローテーション・安全な鍵バックアップの運用改善
- 7-Zip相当の圧縮率、チャンク単位のストリーミング暗号化、低メモリ端末での大容量ファイル試験
- アカウント復旧・パスワードリセットは**提供しません**（決定事項）。パスワードを忘れた場合、アカウントは復旧できません。暗号鍵を失った場合、過去の暗号化メッセージは復元できません。運営者も復旧できません。メールアドレスを収集していないため、メールによる再設定もありません。検討経緯は [ACCOUNT_RECOVERY_OPTIONS_JA.md](docs/ACCOUNT_RECOVERY_OPTIONS_JA.md)
- 管理者パスキー（WebAuthn）認証（管理者はパスワード＋直近再認証のみ）
- 音声通話は全ユーザー向けbeta提供中（照合済み相手のみ、DTLS-SRTP＋署名付きシグナリング）。実機での通話・NAT越え・TURN実接続の検証は継続中
- OIDCログイン連携は契約した特定サービス向けのみ（セルフサービス登録なし）。実機での同意フロー検証は継続中
- 専門家によるセキュリティレビュー

本番URLは https://securechat.hugohinoto.workers.dev/ です（workers.devのまま正式リリースし、独自ドメインへの移転は行いません。OIDC issuerもこのURLです）。

## 利用者・運営向け文書

- [利用規約（ドラフト）](docs/TERMS_JA.md)
- [プライバシーポリシー（ドラフト）](docs/PRIVACY_JA.md)
- [サポート・よくある質問（ドラフト）](docs/SUPPORT_JA.md) — サポートはログイン後のアプリ内バグレポートのみです。ログインできない場合の連絡経路はありません。アカウント復旧もできません。
- [運用手順（障害対応・バックアップ/復旧・ロールバック）](docs/OPERATIONS_JA.md)
- [脆弱性報告](SECURITY.md)
- ライセンス: [LICENSE](LICENSE)（Apache License 2.0）

## SecureDrop セットアップ（実装・環境検証中）

SecureDropを利用するには、Cloudflare R2バケットとD1マイグレーションを準備してください。

```bash
npx wrangler r2 bucket create securechat-files
npx wrangler d1 migrations apply securechat-db --remote
```

`wrangler.jsonc` の `SECURE_DROP_R2` binding は `securechat-files` を参照します。マイグレーション `0013_secure_drop_monthly.sql` と `0014_secure_drop_recipient_binding.sql` を含む全D1マイグレーションをWorker更新前に適用してください。マイグレーション0014では旧bearer-token転送を無効化し、受信者・暗号鍵envelopeがない旧転送を削除キューへ移します。

### 暗号化とアクセス制御

- ブラウザー内でファイルをgzip圧縮し、ランダムな鍵によるAES-256-GCMで暗号化します。
- ファイル鍵は受信者の署名付きP-256アカウント公開鍵に対してECDH-P256 + HKDF-SHA-256でラップします。サーバーはファイル鍵・平文を受け取りません。
- 送信者は暗号化ファイルのSHA-256と鍵envelopeをアカウント署名鍵で署名します。アップロード時はWorkerが署名を検証し、ダウンロード後は受信者ブラウザーも送信者のローカル検証済み指紋で署名を確認します。
- 送信・受信にはログインが必要です。招待承認済み連絡先だけに送信でき、ダウンロードも送信者または受信者の認証セッションに限定します。連絡先確認が解除された後は既存ファイルも取得できません。
- 受信者のアカウント秘密鍵を保持する端末だけが復号できます。別端末で復号するには、その端末で同じアカウント秘密鍵を安全に復元しておく必要があります。

### 容量・クレジット・期限

元ファイル上限は100,000,000バイトです。元ファイルサイズはクライアント申告値として保存しますが、E2EEのままサーバーが平文サイズを独立検証することはできません。課金は平文の申告値ではなく、サーバーがストリームから実測し、R2オブジェクトサイズと照合した暗号化後の保存バイト数を基準にします。1,000,000バイトごとに1クレジット、端数切り上げ、最低1クレジットです。1か月100クレジット、翌月への繰越なしです。

ファイルは最大3回ダウンロード可能です。期限はアップロードから7日または日本時間の月末の早い方です。日本時間の月替わりで旧月の転送はAPIから無効になり、CronがR2をページングして削除し、D1の転送・台帳・残高を削除します。削除に失敗したページは次回Cronで再試行します。Cloudflare側のバックアップ保持まで即時消去するものではありません。

### 実装上の制約と未完了の検証

現在のブラウザー暗号モジュールはgzipストリームで圧縮しますが、AES-GCM Web Crypto APIへ渡す前後でデータをメモリ上に展開します。低メモリ端末で100MBファイルを扱う際の負荷が残ります。gzipは7-Zipと同等の圧縮率を保証しません。チャンク単位のストリーミングAEAD、7-Zip相当の圧縮、実ブラウザー間・複数端末の転送試験、Cloudflare R2/D1実環境試験、独立したセキュリティ監査は未完了です。ファイル転送を本番の高機密用途に使用しないでください。

月末削除はアプリのR2/D1オブジェクトを対象にします。Cloudflareのバックアップ・保持ポリシーによる消去タイミングは別途確認が必要です。

## Cloudflareへの初回セットアップ

### 1. 必要なもの

- Cloudflareアカウント
- Node.js 22.12以降
- このGitHubリポジトリへのアクセス

### 2. D1データベースを作成

ローカルPCでリポジトリを取得し、プロジェクトのルートで実行します。

```bash
npm install
npx wrangler login
npx wrangler d1 create securechat-db
```

コマンド結果に表示された `database_id` をコピーし、ルートの `wrangler.jsonc` の `database_id` にある `REPLACE_WITH_D1_DATABASE_ID` を置き換えてください。database_idは秘密情報ではありません。パスワードやAPIトークンはGitHubに保存しないでください。

### 3. データベースを初期化

```bash
npx wrangler d1 migrations apply securechat-db --remote
```

### 3.1 招待制登録のデータベース移行

招待制登録を有効にするため、D1へ新しいテーブルを追加します。

```bash
npx wrangler d1 migrations apply securechat-db --remote
```

GitHub連携だけでデプロイしている場合も、Workerを更新する前にこのD1マイグレーションを適用してください。Cloudflare DashboardのD1 Consoleを使う場合は、`database/d1-migrations/0004_registration_invites.sql` の内容を実行します。

ログイン後、サイドバーの「アカウント招待」からコードを発行し、新規登録する人へ共有します。登録画面でコードを入力しないとアカウントを作成できません。既存アカウントには影響しません。

### 3.2 永続レート制限のデータベース移行

認証・登録・招待発行のレート制限をWorkerメモリではなくD1で共有するため、`database/d1-migrations/0005_persistent_rate_limits.sql` を適用してください。Wranglerを使う場合は次を実行します。

```bash
npx wrangler d1 migrations apply securechat-db --remote
```

Cloudflare DashboardのD1 Consoleを使う場合は、同ファイルのSQLを一度だけ実行します。これを適用する前に新しいWorkerが動くと、レート制限テーブルがないためAPIがエラーになります。

### 3.3 相互OTP連絡先認証の設定

新しい連絡先登録は、ログイン済みの招待者が招待を作成し、招待された側がログインした状態で承認する方式です。8桁コードの手入力は不要です。`CONTACT_OTP_PEPPER` は旧クライアントが作成したOTP招待との互換性のために残しています。

Node.jsがあるPCでは、次のコマンドで秘密値を生成してWranglerへ登録できます。

```powershell
node -e "process.stdout.write(require('crypto').randomBytes(32).toString('hex'))" | npx wrangler secret put CONTACT_OTP_PEPPER
```

D1の新しいスキーマを適用します。

```bash
npx wrangler d1 migrations apply securechat-db --remote
```

手動でD1 Consoleを操作している場合は、`database/d1-migrations/0003_mutual_otp_contacts.sql` の内容を一度だけ実行してください。既存の連絡先は自動で承認済みにはなりません。新しい招待を作成し、相手側で明示的に承認してください。

### 4. ローカルで確認

```bash
npm run cf:dev
```

表示されたlocalhostのURLを開き、新規登録・ログイン・別ブラウザー間のWebSocketチャットを確認します。

### 5. Cloudflareにデプロイ

```bash
npm run cf:deploy
```

初回デプロイ時にDurable ObjectsのSQLite migration（v1）が適用されます。Workers & PagesのGit連携を設定すると、GitHubの指定ブランチへの更新を自動デプロイにできます。WranglerのGit連携設定を使う場合も、D1のdatabase_idとリモートマイグレーションが先に設定されていることを確認してください。

## GitHub連携デプロイ

Cloudflare DashboardでWorkers & Pagesから既存WorkerをGitHubリポジトリに接続し、次の値を指定します。

- Repository: `hugohinoto/SecureChat`
- Production branch: `main`
- Build command: `npm install`
- Deploy command: `npx wrangler deploy`
- Root directory: リポジトリのルート

`wrangler.jsonc` にD1 bindingとDurable Object bindingが定義されています。初回は必ずD1の `database_id` を実際のIDに置き換え、D1 migrationをremoteに適用してください。

## ローカルの旧Node.js / Render構成

`server/` と `render.yaml` は旧Render構成との比較・移行用に残しています。Cloudflareデプロイでは `worker/index.js` と `wrangler.jsonc` が使用されます。旧Render側のWeb ServiceはCloudflare移行確認が済むまで削除しないでください。

## ヘルスチェック

`GET /api/health` はWorkerとD1の接続状態を返します。正常時は `status: "ok"`、`database: "connected"` になります。

## 無料枠と制限

Cloudflare Workers Freeには日次リクエスト数・CPU時間の制限があり、D1 Freeにはデータベース容量と日次読み書き上限があります。Durable Objects Freeにも日次リクエスト・実行時間の上限があります。利用量が上限に達すると、その日の処理が失敗することがあります。パスワードハッシュは100,000反復のPBKDF2（Cloudflare Workersの上限内）を使うため、FreeプランのCPU制限に達する場合はWorkers Paidへの切り替えが必要です。上限・料金は変わるためCloudflare公式料金ページで確認してください。

## 通信の保護

WorkerはHTTPアクセスをHTTPSへリダイレクトし、HTTPS応答にHSTSを付けます。TLSのバージョン選択はWorkerコードではなくCloudflareのエッジ設定で行われます。Cloudflare Dashboardの「SSL/TLS → Edge Certificates」で、Minimum TLS VersionをTLS 1.2にし、TLS 1.3をOnにしてください。TLS 1.3の設定値は「on」（0-RTTを有効にしない）を選び、「zrt」は選ばないでください。TLS 1.3の有効化とMinimum TLS Versionの設定はCloudflareのエッジ側で適用されます。

## セキュリティ方針

- 独自の暗号アルゴリズムや鍵交換プロトコルを作りません。
- E2EEはSignalが公開する実装や、互換性・保守性を確認した検証済みライブラリを評価して採用します。
- クライアント側の秘密鍵をサーバーへ送らない設計を目指します。
- 鍵のバックアップ、端末追加、本人確認、失効、XSSと配信経路の保護も設計対象です。
- 認証機能が動くことと、メッセージがE2EEで保護されることは別です。
- 専門的なセキュリティレビューを完了するまでは、本番用途の安全性を保証しません。

## OIDCプロバイダー（SecureChatでログイン）

契約した特定のサービス向けに、OpenID Connect（認可コード＋PKCE S256必須）で
ログインを提供します。クライアント登録は管理者のみ（セルフサービスなし）。
スコープは `openid` / `profile` のみで、チャット内容や連絡先へのAPIアクセスは提供しません。
ユーザー識別子（sub）はクライアントごとのペアワイズIDです。

- Discovery: `GET /.well-known/openid-configuration`
- 認可: `GET /oauth/authorize`（同意画面。未ログイン時はログイン後に復帰）
- トークン: `POST /oauth/token`（認可コード5分単回、IDトークンES256・10分、
  アクセストークン1時間、リフレッシュ30日ローテーション＋再利用検知）
- ユーザー情報: `GET /oauth/userinfo`、失効: `POST /oauth/revoke`、鍵: `GET /oauth/jwks.json`

有効化にはマイグレーション `0024_oauth_provider.sql` の適用と、Workerシークレット
`SECURECHAT_OIDC_SIGNING_KEY_JWK`（EC P-256秘密鍵JWK）と
`SECURECHAT_OIDC_SUBJECT_SECRET`（32文字以上）の登録が必要です。
未設定・未適用の間はOIDC経路だけ503で閉じ、チャットには影響しません。
鍵ローテーション時は旧公開鍵を `SECURECHAT_OIDC_PREVIOUS_PUBLIC_JWK` に入れて
JWKSへ併記できます。連携先の登録は管理者API `POST /api/admin/oauth-clients`
（シークレットは発行時に一度だけ表示）で行います。管理コンソールの
「OIDCクライアント」ビューからも登録・一覧・無効化ができ、機密クライアントの
シークレット再発行（`POST /api/admin/oauth-clients/:clientId/rotate-secret`、
旧シークレットは即無効、新シークレットは一度だけ表示）も行えます。
