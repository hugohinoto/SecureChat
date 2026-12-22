import { dataKeyStatus } from "./data-crypto.js";
import { cryptoV2Enabled } from "./crypto-v2-mode.js";

const EXPECTED_TABLES = {
  users: ["id","user_id","password_salt","password_hash","password_iterations","created_at","last_login_at","is_admin","password_changed_at","locale","avatar_key"],
  sessions: ["token_hash","user_id","expires_at","created_at"],
  user_keys: ["user_id","identity_public_key","signed_prekey","signed_prekey_signature","key_version","updated_at","identity_signing_public_key","identity_key_signature","identity_transition_from","identity_transition_signature","identity_backup_version","identity_backup_salt","identity_backup_iv","identity_backup_ciphertext"],
  contacts: ["owner_user_id","contact_user_id","created_at"],
  conversations: ["id","created_by","created_at","expires_in_seconds","kind","title","client_request_id"],
  conversation_members: ["conversation_id","user_id","joined_at","role","member_state"],
  encrypted_messages: ["id","conversation_id","sender_user_id","ciphertext","nonce","algorithm","created_at","expires_at","protocol_version","sender_device_id"],
  conversation_keys: ["conversation_id","user_id","key_envelope","created_at"],
  verified_contact_pairs: ["user_a_id","user_b_id","verified_at"],
  contact_invitations: ["id","inviter_user_id","invitee_user_id","inviter_code_hash","inviter_code_expires_at","inviter_attempts","invitee_code_hash","invitee_code_expires_at","invitee_attempts","invitee_verified_at","inviter_verified_at","expires_at","created_at"],
  registration_invites: ["id","created_by_user_id","code_hash","expires_at","created_at","used_at"],
  rate_limit_buckets: ["bucket_key","window_started_at","request_count","expires_at"],
  announcements: ["id","title","body","published","created_by_user_id","created_at","updated_at","published_at","title_ciphertext","body_ciphertext","encryption_version","expires_at"],
  admin_audit_logs: ["id","admin_user_id","action","target_user_id","details_json","created_at"],
  bug_reports: ["id","reporter_user_id","encrypted_payload","status","created_at","updated_at","resolved_at"],
  conversation_pairs: ["user_a_id","user_b_id","conversation_id","created_at"],
  conversation_reads: ["conversation_id","user_id","last_read_at","last_read_message_id","updated_at"],
  crypto_devices: ["user_id","device_id","device_keys_json","account_authorization_signature","created_at","updated_at","last_seen_at","revoked_at"],
  crypto_one_time_keys: ["id","user_id","device_id","key_id","algorithm","key_json","is_fallback","created_at","claimed_at","claimed_by_user_id","claimed_by_device_id"],
  crypto_to_device_inbox: ["id","recipient_user_id","recipient_device_id","sender_user_id","sender_device_id","event_type","content_json","transaction_id","created_at","expires_at"],
  conversation_crypto_modes: ["conversation_id","protocol_version","enabled_by_user_id","enabled_at"],
  conversation_crypto_approvals: ["conversation_id","user_id","approved_at"],
  crypto_used_megolm_sessions: ["conversation_id","sender_user_id","sender_device_id","session_id","message_id","created_at"],
  secure_drop_credit_accounts: ["user_id","month_key","granted_credits","balance","updated_at","christmas_granted_credits","christmas_balance","christmas_expires_at","christmas_awarded_at"],
  secure_drop_credit_ledger: ["id","user_id","month_key","delta","reason","reference_id","created_at"],
  secure_drop_transfers: ["id","user_id","month_key","object_key","token_hash","original_size_bytes","stored_size_bytes","created_at","expires_at","download_count","download_limit","recipient_user_id","key_envelope_json","status","updated_at","storage_backend","priority","paid_download_count"],
  secure_drop_maintenance: ["id","current_month","cursor","completed_at"],
  secure_drop_deletion_jobs: ["transfer_id","object_key","reason","attempts","next_attempt_at","created_at","updated_at"],
  secure_drop_file_chunks: ["transfer_id","chunk_index","chunk_data","chunk_size_bytes","sha256","created_at"],
  secure_drop_preempted_uploads: ["transfer_id","user_id","recipient_user_id","month_key","original_size_bytes","stored_size_bytes","created_at","acknowledged_at"],
  oauth_clients: ["client_id","secret_hash","name","redirect_uris_json","allowed_scopes","status","created_by","created_at"],
  oauth_codes: ["code_hash","client_id","user_id","redirect_uri","scope","nonce","code_challenge","expires_at","used_at"],
  oauth_tokens: ["token_hash","kind","client_id","user_id","scope","family_id","expires_at","revoked_at","created_at"],
  oauth_consents: ["user_id","client_id","scope","granted_at"],
  christmas_referrals: ["invitee_user_id","inviter_user_id","registration_invite_id","registered_at"],
  christmas_credit_ledger: ["id","user_id","delta","reason","reference_id","created_at"],
  secure_drop_download_requests: ["request_id","transfer_id","user_id","month_key","download_count_after","paid_download_count_after","attempt_count","christmas_credits","monthly_credits","created_at"]
};

const EXPECTED_INDEXES = [
  "sessions_user_id_idx","sessions_expires_at_idx",
  "conversations_member_lookup_idx","encrypted_messages_expiry_idx","encrypted_messages_conversation_idx",
  "contacts_lookup_idx","conversation_keys_user_idx",
  "contact_invitations_inviter_idx","contact_invitations_invitee_idx",
  "registration_invites_creator_idx","registration_invites_expiry_idx",
  "rate_limit_buckets_expiry_idx","announcements_published_idx",
  "admin_audit_logs_created_at_idx","admin_audit_logs_admin_user_idx",
  "announcements_expiry_idx","bug_reports_status_created_idx","bug_reports_reporter_idx",
  "users_created_at_admin_idx","users_last_login_idx","conversation_reads_user_idx",
  "crypto_devices_user_active_idx","crypto_one_time_keys_claim_idx","crypto_to_device_inbox_poll_idx","conversation_crypto_approvals_user_idx",
  "crypto_used_megolm_sessions_created_idx",
  "secure_drop_credit_ledger_month_idx","secure_drop_transfers_owner_month_idx","secure_drop_transfers_expiry_idx","secure_drop_transfers_recipient_month_idx","secure_drop_transfers_status_updated_idx",
  "secure_drop_deletion_jobs_due_idx","secure_drop_transfers_storage_capacity_idx","secure_drop_preempted_uploads_user_idx","idx_conversations_client_request","idx_oauth_tokens_family",
  "christmas_referrals_inviter_idx","christmas_credit_ledger_user_idx","secure_drop_download_requests_transfer_idx"
];

const EXPECTED_MIGRATIONS = [
  "0001_initial.sql","0002_private_chat_e2ee.sql","0003_mutual_otp_contacts.sql",
  "0004_registration_invites.sql","0005_persistent_rate_limits.sql","0006_admin_console.sql",
  "0007_admin_password_rotation.sql","0008_admin_security_reports.sql",
  "0009_signed_identity_keys.sql","0010_unique_conversation_pairs.sql",
  "0011_multi_device_identity_backup_and_reads.sql","0012_device_scoped_ratchet_transport.sql",
  "0013_secure_drop_monthly.sql","0014_secure_drop_recipient_binding.sql",
  "0015_secure_drop_deletion_verification.sql","0016_secure_drop_d1_chunk_storage.sql",
  "0017_bug_report_replies.sql","0018_forward_secrecy_sessions.sql",
  "0019_secure_drop_paid_downloads.sql","0020_user_locale.sql","0021_user_avatar.sql",
  "0023_group_conversations.sql","0024_oauth_provider.sql","0025_christmas_fair_2026.sql"
];

// Cloudflare D1 system-owned objects. These are not application schema.
const SYSTEM_RESERVED_D1_OBJECTS = new Set(["_cf_KV"]);
const NON_APPLICATION_D1_OBJECTS = new Set([...SYSTEM_RESERVED_D1_OBJECTS, "d1_migrations"]);

const EXPECTED_FOREIGN_KEYS = [
  ["sessions","user_id","users","id"],
  ["user_keys","user_id","users","id"],
  ["contacts","owner_user_id","users","id"],["contacts","contact_user_id","users","id"],
  ["conversations","created_by","users","id"],
  ["conversation_members","conversation_id","conversations","id"],["conversation_members","user_id","users","id"],
  ["encrypted_messages","conversation_id","conversations","id"],["encrypted_messages","sender_user_id","users","id"],
  ["conversation_keys","conversation_id","conversations","id"],["conversation_keys","user_id","users","id"],
  ["verified_contact_pairs","user_a_id","users","id"],["verified_contact_pairs","user_b_id","users","id"],
  ["contact_invitations","inviter_user_id","users","id"],["contact_invitations","invitee_user_id","users","id"],
  ["registration_invites","created_by_user_id","users","id"],
  ["bug_reports","reporter_user_id","users","id"],
  ["conversation_pairs","user_a_id","users","id"],["conversation_pairs","user_b_id","users","id"],
  ["conversation_pairs","conversation_id","conversations","id"],
  ["conversation_reads","conversation_id","conversations","id"],
  ["conversation_reads","user_id","users","id"],
  ["crypto_devices","user_id","users","id"],
  ["crypto_one_time_keys","user_id","crypto_devices","user_id"],
  ["crypto_one_time_keys","device_id","crypto_devices","device_id"],
  ["crypto_one_time_keys","claimed_by_user_id","users","id"],
  ["crypto_to_device_inbox","recipient_user_id","users","id"],
  ["crypto_to_device_inbox","sender_user_id","users","id"],
  ["conversation_crypto_modes","conversation_id","conversations","id"],
  ["conversation_crypto_modes","enabled_by_user_id","users","id"],
  ["conversation_crypto_approvals","conversation_id","conversations","id"],
  ["conversation_crypto_approvals","user_id","users","id"],
  ["crypto_used_megolm_sessions","conversation_id","conversations","id"],
  ["crypto_used_megolm_sessions","sender_user_id","users","id"],
  ["secure_drop_credit_accounts","user_id","users","id"],
  ["secure_drop_credit_ledger","user_id","users","id"],
  ["secure_drop_transfers","user_id","users","id"],
  ["secure_drop_transfers","recipient_user_id","users","id"],
  ["secure_drop_file_chunks","transfer_id","secure_drop_transfers","id"],
  ["secure_drop_preempted_uploads","user_id","users","id"],
  ["secure_drop_preempted_uploads","recipient_user_id","users","id"],
  ["oauth_clients","created_by","users","id"],
  ["oauth_codes","client_id","oauth_clients","client_id"],["oauth_codes","user_id","users","id"],
  ["oauth_tokens","client_id","oauth_clients","client_id"],["oauth_tokens","user_id","users","id"],
  ["oauth_consents","user_id","users","id"],["oauth_consents","client_id","oauth_clients","client_id"],
  ["christmas_referrals","invitee_user_id","users","id"],
  ["christmas_referrals","inviter_user_id","users","id"],
  ["christmas_credit_ledger","user_id","users","id"],
  ["secure_drop_download_requests","transfer_id","secure_drop_transfers","id"],
  ["secure_drop_download_requests","user_id","users","id"]
];

function add(checks,id,label,status,detail,extra={}) {
  checks.push({id,label,status,detail,...extra});
}
async function runIsolated(checks,id,label,fn) {
  try {
    const result=await fn();
    add(checks,id,label,result.status,result.detail,result.extra||{});
  } catch(error) {
    add(checks,id,label,"error",
      "検査自体を完了できませんでした。安全とは判定していません。 ("+String(error?.message||error).slice(0,180)+")",
      {complete:false});
  }
}
function rows(result) { return Array.isArray(result?.results)?result.results:[]; }
function firstValue(record) { return record && Object.values(record)[0]; }
function summarize(checks) {
  const statuses=checks.map(check=>check.status);
  const overall=statuses.includes("error")?"error":
    statuses.includes("critical")?"critical":
    statuses.includes("warning")?"warning":"ok";
  return {
    overall,
    checkedAt:Date.now(),
    coverage:{total:checks.length,completed:checks.filter(x=>x.complete!==false).length,notCompleted:checks.filter(x=>x.complete===false).length},
    checks
  };
}

async function checkSchema(env,checks) {
  await runIsolated(checks,"schema-inventory","D1テーブル・カラム構造",async()=>{
    const objects=rows(await env.DB.prepare(
      "SELECT name,type,sql FROM sqlite_master WHERE type IN ('table','view','trigger') AND name NOT LIKE 'sqlite_%'"
    ).all());
    // Ignore D1's reserved storage table when comparing application schema.
    const applicationObjects=objects.filter(item=>!NON_APPLICATION_D1_OBJECTS.has(item.name));
    const tableNames=new Set(applicationObjects.filter(x=>x.type==="table").map(x=>x.name));
    const missingTables=[],missingColumns=[];
    for(const [table,columns] of Object.entries(EXPECTED_TABLES)) {
      if(!tableNames.has(table)){missingTables.push(table);continue;}
      const info=rows(await env.DB.prepare('PRAGMA table_info("'+table+'")').all());
      const names=new Set(info.map(x=>x.name));
      for(const column of columns)if(!names.has(column))missingColumns.push(table+"."+column);
    }
    if(missingTables.length||missingColumns.length) {
      return {status:"critical",detail:"スキーマ差分を検出しました。欠落テーブル: "+(missingTables.join(", ")||"なし")+"。欠落カラム: "+(missingColumns.join(", ")||"なし")+"。マイグレーション状態とDB接続先を確認してください。"};
    }
    return {status:"ok",detail:"必須 "+Object.keys(EXPECTED_TABLES).length+" テーブルと定義済み必須カラムをすべて確認しました。追加テーブル: "+Math.max(0,tableNames.size-Object.keys(EXPECTED_TABLES).length)+"。"};
  });

  await runIsolated(checks,"schema-unexpected-objects","未登録のD1スキーマオブジェクト",async()=>{
    const objects=rows(await env.DB.prepare(
      "SELECT name,type FROM sqlite_master WHERE type IN ('table','view','trigger') AND name NOT LIKE 'sqlite_%'"
    ).all());
    const known=new Set([...Object.keys(EXPECTED_TABLES),"d1_migrations"]);
    const extras=objects.filter(item=>!known.has(item.name)&&!SYSTEM_RESERVED_D1_OBJECTS.has(item.name));
    return extras.length
      ? {status:"warning",detail:"リポジトリの想定スキーマにないDBオブジェクトがあります。用途を確認してください: "+extras.map(item=>item.type+":"+item.name).join(", ")}
      : {status:"ok",detail:"未登録のテーブル・ビュー・トリガーはありません。"};
  });

  await runIsolated(checks,"schema-constraints","SQL制約・データ保持ルール",async()=>{
    const objects=rows(await env.DB.prepare("SELECT name,type,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all());
    const definitions=new Map(objects.map(item=>[item.name,String(item.sql||"").toLowerCase().replace(/\s|["\x60]/g,"")]));
    const requirements=[
      ["users","user_idtextnotnullunique"],
      ["conversations","check(expires_in_seconds=3600)"],
      ["encrypted_messages","check(expires_at=created_at+3600000)"],
      ["contact_invitations","check(inviter_attemptsbetween0and5)"],
      ["contact_invitations","check(invitee_attemptsbetween0and5)"],
      ["conversation_pairs","check(user_a_id<user_b_id)"]
    ];
    const missing=requirements.filter(([table,fragment])=>!definitions.get(table)?.includes(fragment));
    return missing.length
      ? {status:"critical",detail:"必須SQL制約が見つかりません: "+missing.map(([table,fragment])=>table+" ("+fragment+")").join(", ")}
      : {status:"ok",detail:"ユーザーID一意性、保存期限、OTP試行回数、会話ペア順序のSQL制約を確認しました。"};
  });

  await runIsolated(checks,"schema-indexes","SQLインデックス構成",async()=>{
    const result=rows(await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'").all());
    const found=new Set(result.map(x=>x.name));
    const missing=EXPECTED_INDEXES.filter(name=>!found.has(name));
    return missing.length
      ? {status:"warning",detail:"性能・検索範囲を支える必須インデックスが "+missing.length+" 件不足しています: "+missing.join(", ")}
      : {status:"ok",detail:"定義済み必須インデックス "+EXPECTED_INDEXES.length+" 件を確認しました。"};
  });

  await runIsolated(checks,"schema-foreign-keys","外部キー制約の定義",async()=>{
    const cache=new Map();
    const missing=[];
    for(const [table,from,to,ref] of EXPECTED_FOREIGN_KEYS) {
      if(!cache.has(table)) {
        const result=rows(await env.DB.prepare('PRAGMA foreign_key_list("'+table+'")').all());
        cache.set(table,result);
      }
      if(!cache.get(table).some(x=>x.from===from&&x.table===to&&x.to===ref))missing.push(table+"."+from+" → "+to+"."+ref);
    }
    return missing.length
      ? {status:"critical",detail:"必要な外部キー制約が不足しています: "+missing.join("; ")}
      : {status:"ok",detail:"必須外部キー制約 "+EXPECTED_FOREIGN_KEYS.length+" 件を確認しました。"};
  });

  await runIsolated(checks,"schema-migrations","D1マイグレーション履歴",async()=>{
    const exists=await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='d1_migrations'").first();
    if(!exists)return {status:"warning",detail:"d1_migrations が存在せず、適用済みマイグレーション履歴を確認できません。SQLエディターで手動適用したDBの場合は履歴の整備が必要です。スキーマ検査は別途実施しています。",extra:{complete:false}};
    const applied=rows(await env.DB.prepare("SELECT name FROM d1_migrations").all()).map(x=>String(x.name||"").split("/").pop());
    const appliedNormalized=new Set(applied.map(x=>x.replace(/\.sql$/,"")));
    const missing=EXPECTED_MIGRATIONS.filter(name=>!appliedNormalized.has(name.replace(/\.sql$/,"")));
    return missing.length
      ? {status:"critical",detail:"未適用の必須マイグレーション: "+missing.join(", ")}
      : {status:"ok",detail:"必須マイグレーション "+EXPECTED_MIGRATIONS.length+" 件が適用済みです。適用履歴 "+applied.length+" 件。"};
  });
}

async function checkDatabaseIntegrity(env,checks) {
  await runIsolated(checks,"db-quick-check","D1データベース整合性",async()=>{
    const result=await env.DB.prepare("PRAGMA quick_check").first();
    const value=String(firstValue(result)||"").toLowerCase();
    return value==="ok"
      ? {status:"ok",detail:"SQLite quick_check は OK を返しました。"}
      : {status:"critical",detail:"quick_check が異常を返しました: "+value.slice(0,400)};
  });
  await runIsolated(checks,"db-foreign-key-check","外部キー参照整合性",async()=>{
    const result=rows(await env.DB.prepare("PRAGMA foreign_key_check").all());
    return result.length
      ? {status:"critical",detail:"外部キー違反を "+result.length+" 件検出しました。先頭: "+JSON.stringify(result.slice(0,3))}
      : {status:"ok",detail:"外部キー違反は検出されませんでした。"};
  });
  await runIsolated(checks,"db-query-health","D1読み書きAPI",async()=>{
    const result=await env.DB.prepare("SELECT 1 AS ok").first();
    return Number(result?.ok)===1
      ? {status:"ok",detail:"D1の実行クエリを確認しました。"}
      : {status:"error",detail:"D1の応答が想定外です。",extra:{complete:false}};
  });
}

async function checkKeyRotation(env,checks,keyStatus) {
  await runIsolated(checks,"key-rotation","暗号鍵ローテーション",async()=>{
    if(!keyStatus.activeKeyReady) {
      return {status:"error",detail:"現行鍵 v"+keyStatus.activeVersion+" が未設定です。"};
    }
    const usage=rows(await env.DB.prepare(`
      SELECT key_version, COUNT(*) AS record_count
      FROM (
        SELECT 'announcement' AS record_type, id AS record_id,
               CAST(substr(title_ciphertext,6,instr(substr(title_ciphertext,6),':')-1) AS INTEGER) AS key_version
        FROM announcements WHERE title_ciphertext LIKE 'enc:v%:%'
        UNION
        SELECT 'announcement' AS record_type, id AS record_id,
               CAST(substr(body_ciphertext,6,instr(substr(body_ciphertext,6),':')-1) AS INTEGER) AS key_version
        FROM announcements WHERE body_ciphertext LIKE 'enc:v%:%'
        UNION
        SELECT 'admin-audit' AS record_type, id AS record_id,
               CAST(substr(details_json,6,instr(substr(details_json,6),':')-1) AS INTEGER) AS key_version
        FROM admin_audit_logs WHERE details_json LIKE 'enc:v%:%'
        UNION
        SELECT 'bug-report' AS record_type, id AS record_id,
               CAST(substr(encrypted_payload,6,instr(substr(encrypted_payload,6),':')-1) AS INTEGER) AS key_version
        FROM bug_reports WHERE encrypted_payload LIKE 'enc:v%:%'
      )
      GROUP BY key_version
      ORDER BY key_version
    `).all()).map(item=>({
      version:Number(item.key_version),
      count:Number(item.record_count||0)
    })).filter(item=>Number.isSafeInteger(item.version)&&item.version>0&&item.count>0);
    const oldRows=usage.filter(item=>item.version<keyStatus.activeVersion);
    const futureRows=usage.filter(item=>item.version>keyStatus.activeVersion);
    const oldCount=oldRows.reduce((sum,item)=>sum+item.count,0);
    const missingOldKeys=oldRows.filter(item=>!keyStatus.configuredVersions.includes(item.version));
    if(missingOldKeys.length) {
      return {
        status:"critical",
        detail:"旧鍵で暗号化されたデータが "+oldCount+" 件残っていますが、必要な鍵世代 v"+missingOldKeys.map(item=>item.version).join(", v")+" が未設定です。旧鍵を復元するまで移行を止めてください。"
      };
    }
    if(oldCount>0) {
      return {
        status:"warning",
        detail:"現行鍵 v"+keyStatus.activeVersion+" への移行中です。旧世代データが "+oldCount+" 件残っています（"+oldRows.map(item=>"v"+item.version+":"+item.count+"件").join(", ")+"）。旧鍵を削除しないでください。"
      };
    }
    if(futureRows.length) {
      return {
        status:"warning",
        detail:"現行鍵 v"+keyStatus.activeVersion+" より新しい鍵世代のデータが "+futureRows.reduce((sum,item)=>sum+item.count,0)+" 件あります。ACTIVE_VERSIONの設定を確認してください。"
      };
    }
    if(keyStatus.activeVersion===1) {
      return {
        status:"warning",
        detail:"現行鍵 v1、設定済み世代: "+(keyStatus.configuredVersions.map(value=>"v"+value).join(", ")||"なし")+
          "。ローテーションはまだ開始されていません。v2のSecretを追加し、ACTIVE_VERSIONを切り替えてから残件数を確認してください。"
      };
    }
    return {
      status:"ok",
      detail:"現行鍵 v"+keyStatus.activeVersion+" で暗号化されたデータを確認しました。旧世代の暗号化データは0件です。旧鍵はバックアップと保持方針を確認するまで削除しないでください。"
    };
  });
}

async function checkDataState(env,checks,keyStatus) {
  await runIsolated(checks,"sensitive-data-migration","機密データ暗号化状態",async()=>{
    const prefix="enc:v"+keyStatus.activeVersion+":%";
    const [notices,logs,reports]=await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS count FROM announcements WHERE encryption_version=0 OR title_ciphertext IS NULL OR body_ciphertext IS NULL OR title_ciphertext NOT LIKE ? OR body_ciphertext NOT LIKE ?").bind(prefix,prefix).first(),
      env.DB.prepare("SELECT COUNT(*) AS count FROM admin_audit_logs WHERE details_json NOT LIKE ?").bind(prefix).first(),
      env.DB.prepare("SELECT COUNT(*) AS count FROM bug_reports WHERE encrypted_payload NOT LIKE ?").bind(prefix).first()
    ]);
    const n=Number(notices?.count||0),l=Number(logs?.count||0),r=Number(reports?.count||0);
    const count=n+l+r;
    return count
      ? {status:"warning",detail:"暗号化移行が必要な行: お知らせ "+n+" 件、監査ログ "+l+" 件、バグ報告 "+r+" 件。"}
      : {status:"ok",detail:"お知らせ・監査ログ・バグ報告の機密データは現行鍵形式です。"};
  });

  await runIsolated(checks,"identity-key-proofs","署名付きユーザー公開鍵",async()=>{
    const r=await env.DB.prepare("SELECT COUNT(*) AS count FROM user_keys WHERE identity_signing_public_key IS NULL OR TRIM(identity_signing_public_key)='' OR identity_key_signature IS NULL OR TRIM(identity_key_signature)=''").first();
    const count=Number(r?.count||0);
    return count
      ? {status:"critical",detail:"署名証明が未登録の公開鍵が "+count+" 件あります。該当ユーザーに最新版で再登録してもらってください。"}
      : {status:"ok",detail:"全登録公開鍵にアカウントIDとの署名証明があります。初回指紋照合は別経路で必要です。"};
  });

  await runIsolated(checks,"expired-sessions","期限切れセッションの清掃",async()=>{
    const r=await env.DB.prepare("SELECT COUNT(*) AS count FROM sessions WHERE expires_at<=?").bind(Date.now()).first();
    const count=Number(r?.count||0);
    return count
      ? {status:"warning",detail:"期限切れセッションが "+count+" 件残っています。Cron実行・削除処理を確認してください。"}
      : {status:"ok",detail:"期限切れセッションは残っていません。"};
  });

  await runIsolated(checks,"message-retention","メッセージ保存期限",async()=>{
    const r=await env.DB.prepare("SELECT COUNT(*) AS count FROM encrypted_messages WHERE expires_at<>created_at+3600000 OR expires_at<=created_at").first();
    const count=Number(r?.count||0);
    return count
      ? {status:"critical",detail:"1時間の保存期限ルールに違反するメッセージが "+count+" 件あります。"}
      : {status:"ok",detail:"保存中メッセージの期限は作成時刻から1時間に制限されています。"};
  });

  await runIsolated(checks,"conversation-pair-integrity","個別チャットの一意性",async()=>{
    const r=await env.DB.prepare(
      "SELECT COUNT(*) AS count FROM (SELECT user_a_id,user_b_id,COUNT(*) AS n FROM conversation_pairs GROUP BY user_a_id,user_b_id HAVING n>1)"
    ).first();
    const count=Number(r?.count||0);
    return count
      ? {status:"critical",detail:"同じユーザー組の会話マッピング重複が "+count+" 件あります。"}
      : {status:"ok",detail:"同じユーザー組の会話が重複しないことを確認しました。"};
  });
}

async function checkExternalEngines(env,checks) {
  const token=env.SECURITY_SCAN_GITHUB_TOKEN;
  if(typeof token!=="string"||token.length<20) {
    add(checks,"external-engines","外部セキュリティエンジン連携","warning",
      "Semgrep・SQLFluff・OWASP ZAP を GitHub Actions で実行します。管理画面で最新結果を照合するには Worker Secret SECURITY_SCAN_GITHUB_TOKEN（対象リポジトリの Actions: read）が必要です。未連携・未実行は安全と判定しません。",
      {complete:false,url:"https://github.com/hugohinoto/SecureChat/actions/workflows/security-scan.yml"});
    return;
  }
  try {
    const headers={
      Accept:"application/vnd.github+json",
      Authorization:"Bearer "+token,
      "X-GitHub-Api-Version":"2022-11-28",
      "User-Agent":"SecureChat-Security-Diagnostics"
    };
    const runResponse=await fetch(
      "https://api.github.com/repos/hugohinoto/SecureChat/actions/workflows/security-scan.yml/runs?branch=main&per_page=10",
      {headers,signal:AbortSignal.timeout(6000)}
    );
    if(!runResponse.ok)throw new Error("GitHub Actions API HTTP "+runResponse.status);
    const payload=await runResponse.json();
    const latest=(payload.workflow_runs||[]).find(run=>["push","schedule","workflow_dispatch"].includes(run.event));
    if(!latest) {
      add(checks,"external-engines","外部セキュリティエンジン連携","warning",
        "main ブランチのスキャン実行結果がありません。安全とは判定していません。",
        {complete:false,url:"https://github.com/hugohinoto/SecureChat/actions/workflows/security-scan.yml"});
      return;
    }
    const jobsResponse=await fetch(latest.jobs_url,{headers,signal:AbortSignal.timeout(6000)});
    if(!jobsResponse.ok)throw new Error("GitHub Actions jobs API HTTP "+jobsResponse.status);
    const jobsPayload=await jobsResponse.json(),jobs=jobsPayload.jobs||[];
    const expected=[
      ["semgrep","Semgrep SAST"],
      ["sqlfluff","SQLFluff SQL parse"],
      ["zap","OWASP ZAP passive DAST"]
    ];
    for(const [jobName,label] of expected) {
      const job=jobs.find(item=>item.name.toLowerCase().includes(jobName));
      if(!job) {
        add(checks,"engine-"+jobName,label,"warning",
          "最新スキャンにこのエンジンの結果がありません。未実行を安全とは判定しません。",
          {complete:false,url:latest.html_url});
        continue;
      }
      const status=job.status==="completed"
        ? (job.conclusion==="success"?"ok":job.conclusion==="failure"?"critical":"warning")
        : "warning";
      add(checks,"engine-"+jobName,label,status,
        "実行: "+job.status+" / 結果: "+(job.conclusion||"未完了")+" / "+new Date(job.started_at||latest.created_at).toLocaleString("ja-JP"),
        {complete:job.status==="completed",url:latest.html_url});
    }
  } catch(error) {
    add(checks,"external-engines","外部セキュリティエンジン連携","error",
      "外部スキャンの結果を取得できませんでした。通信・トークン権限・GitHub Actionsの状態を確認してください。安全とは判定していません。 ("+String(error?.message||error).slice(0,160)+")",
      {complete:false,url:"https://github.com/hugohinoto/SecureChat/actions/workflows/security-scan.yml"});
  }
}

export async function summarizeSecurityDiagnostics(env) {
  const checks=[];
  let keyStatus={activeVersion:1,configuredVersions:[],activeKeyReady:false};
  try { keyStatus=dataKeyStatus(env); } catch {}
  add(checks,"data-key","保存データ暗号鍵",keyStatus.activeKeyReady?"ok":"error",
    keyStatus.activeKeyReady
      ? "現行鍵 v"+keyStatus.activeVersion+" を確認しました。設定済み世代: "+keyStatus.configuredVersions.join(", ")+"."
      : "現行鍵 v"+keyStatus.activeVersion+" が未設定、または32バイト未満です。");
  const otpReady=typeof env.CONTACT_OTP_PEPPER==="string"&&env.CONTACT_OTP_PEPPER.length>=32;
  add(checks,"otp-key","OTP秘密値",otpReady?"ok":"error",
    otpReady?"CONTACT_OTP_PEPPER を確認しました。":"CONTACT_OTP_PEPPER が未設定、または短すぎます。");
  await checkDatabaseIntegrity(env,checks);
  await checkSchema(env,checks);
  await checkDataState(env,checks,keyStatus);
  await checkKeyRotation(env,checks,keyStatus);
  const cryptoV2Configured = cryptoV2Enabled(env);
  add(checks,"forward-secrecy","前方秘匿性","critical",
    cryptoV2Configured
      ? "暗号v2の機能フラグは有効ですが、独立レビュー・2ユーザー複数端末E2E試験・復旧/再送/順序制御のリリースゲートを満たした証拠がありません。本番で前方秘匿性を保証済みとは判定しません。"
      : "端末別Olm/Megolm v2の機能フラグは無効です。v2の新規利用・会話切り替えは停止しています。独立レビュー・複数端末E2E試験・復旧検証の証跡も未完了です。安全性を検証済みとは判定しません。");
  add(checks,"passkeys","管理者パスキー","warning",
    "管理者ログインはパスワード認証のみです。WebAuthnパスキーによる追加認証、予備認証器、回復手順は未実装です。");
  add(checks,"cloudflare-logs","Cloudflare Invocation Logs","warning",
    "wrangler.jsonc では自動Invocation Logsを無効化し、Workerのconsole出力は固定ラベルのみとする検査を追加しています。ただしCloudflareアカウント側のログ保持・閲覧権限と本番設定の反映はこの診断から確認できません。",{complete:false});
  await checkExternalEngines(env,checks);
  return summarize(checks);
}

export const securityDiagnosticSchema = {
  tables:Object.keys(EXPECTED_TABLES),
  indexes:EXPECTED_INDEXES,
  migrations:EXPECTED_MIGRATIONS,
  foreignKeys:EXPECTED_FOREIGN_KEYS
};
