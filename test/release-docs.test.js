// Release documentation must stay honest and consistent with production.
// These checks guard against stale claims (e.g. the old PBKDF2 count or a
// "prototype" declaration) creeping back in before the formal release.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";

const read = (rel) => readFileSync(new URL(`../${rel}`, import.meta.url), "utf8");

test("release documents exist", () => {
  for (const rel of [
    "LICENSE",
    "SECURITY.md",
    "docs/TERMS_JA.md",
    "docs/PRIVACY_JA.md",
    "docs/SUPPORT_JA.md",
    "docs/OPERATIONS_JA.md",
    "docs/ACCOUNT_RECOVERY_OPTIONS_JA.md",
  ]) {
    assert.ok(existsSync(new URL(`../${rel}`, import.meta.url)), rel);
  }
});

test("README states current PBKDF2 count and honest limitations", () => {
  const readme = read("README.md");
  assert.match(readme, /100,000反復/);
  assert.doesNotMatch(readme, /600,000反復/);
  assert.doesNotMatch(readme, /開発用プロトタイプ/);
  assert.match(readme, /前方秘匿性/);
  assert.match(readme, /独立.*監査.*未実施|独立レビュー/);
  assert.match(readme, /招待コード制/);
});

test("terms and privacy disclose invite-only registration and no email reset", () => {
  const terms = read("docs/TERMS_JA.md");
  assert.match(terms, /招待コード/);
  assert.match(terms, /メールによる再設定はできません|メールによるパスワード再設定は提供しません/);
  const privacy = read("docs/PRIVACY_JA.md");
  assert.match(privacy, /メールアドレス・電話番号・実名は収集しません/);
});

test("undecided items stay as explicit placeholders, not silent decisions", () => {
  for (const rel of ["docs/TERMS_JA.md", "docs/PRIVACY_JA.md", "docs/SUPPORT_JA.md"]) {
    assert.match(read(rel), /【要決定:/, rel);
  }
  assert.match(read("docs/ACCOUNT_RECOVERY_OPTIONS_JA.md"), /復旧なしと明示して公開する/);
  assert.match(read("docs/TERMS_JA.md"), /アカウントは復旧できません/);
  assert.match(read("README.md"), /運営者も復旧できません/);
  assert.match(read("docs/TERMS_JA.md"), /SecureChat運営/);
  assert.match(read("docs/SUPPORT_JA.md"), /ログインできない場合の連絡経路はありません/);
  assert.match(read("docs/PRIVACY_JA.md"), /アプリ内バグレポートのみ/);
});
