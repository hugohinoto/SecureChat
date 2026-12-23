import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("Browser locale is detected when no explicit language preference is saved", async () => {
  const source = await readFile(new URL("../public/i18n.js", import.meta.url), "utf8");
  assert.match(source, /I18N_STORAGE_KEY\s*=\s*"securechat-language"/);
  assert.match(source, /SUPPORTED_LOCALES\s*=\s*\["ja", "en", "zh", "ko", "es"\]/);
  assert.match(source, /detectBrowserLocale/);
  assert.match(source, /browserNavigator\?\.languages/);
  assert.match(source, /localStorage\.setItem\(I18N_STORAGE_KEY, next\)/);
});

test("Browser locale detection maps supported language tags and falls back to English", async () => {
  const i18n = await import("../public/i18n.js?browser-locale-test");
  assert.equal(i18n.detectBrowserLocale({ languages:["ja-JP","en-US"], language:"en-US" }), "ja");
  assert.equal(i18n.detectBrowserLocale({ languages:["zh-Hant-TW"], language:"en-US" }), "zh");
  assert.equal(i18n.detectBrowserLocale({ languages:["es-MX"], language:"es-MX" }), "es");
  assert.equal(i18n.detectBrowserLocale({ languages:["fr-FR"], language:"fr-FR" }), "en");
});

test("All five UI surfaces include a language selector and set document language", async () => {
  for (const file of ["index.html", "secure-drop.html", "admin.html", "bug-report.html", "settings.html"]) {
    const html = await readFile(new URL("../public/" + file, import.meta.url), "utf8");
    assert.match(html, /<html lang="ja"[\s>]/);
    assert.match(html, /data-language-selector/);
    assert.match(html, /<option value="ja">日本語<\/option>/);
    assert.match(html, /<option value="en">English<\/option>/);
    assert.match(html, /<option value="zh">简体中文<\/option>/);
    assert.match(html, /<option value="ko">한국어<\/option>/);
    assert.match(html, /<option value="es">Español<\/option>/);
  }
  const source = await readFile(new URL("../public/i18n.js", import.meta.url), "utf8");
  assert.match(source, /document\.documentElement\.lang\s*=\s*next/);
});

test("Static and dynamic surfaces reference shared translations", async () => {
  for (const file of ["app.js", "secure-drop-app.js", "admin.js", "bug-report.js"]) {
    const source = await readFile(new URL("../public/" + file, import.meta.url), "utf8");
    assert.match(source, /i18n\.js/);
  }
  const i18n = await readFile(new URL("../public/i18n.js", import.meta.url), "utf8");
  assert.match(i18n, /"title\.chat"/);
  assert.match(i18n, /"title\.secureDrop"/);
  assert.match(i18n, /"title\.admin"/);
  assert.match(i18n, /"title\.bugReport"/);
  assert.match(i18n, /securechat:localechange/);
});

test("Dynamic crypto, admin, and SecureDrop messages switch ja → en → ja", async () => {
  const saved = new Map();
  const previous = {
    localStorage: Object.getOwnPropertyDescriptor(globalThis, "localStorage"),
    document: Object.getOwnPropertyDescriptor(globalThis, "document"),
    NodeFilter: Object.getOwnPropertyDescriptor(globalThis, "NodeFilter"),
    CustomEvent: Object.getOwnPropertyDescriptor(globalThis, "CustomEvent"),
    navigator: Object.getOwnPropertyDescriptor(globalThis, "navigator")
  };
  globalThis.localStorage = {
    getItem: key => saved.get(key) ?? null,
    setItem: (key, value) => saved.set(key, value)
  };
  globalThis.document = {
    documentElement: { lang:"ja" },
    querySelectorAll: () => [],
    createTreeWalker: () => ({ nextNode: () => false }),
    dispatchEvent: () => true
  };
  globalThis.NodeFilter = { SHOW_TEXT:4 };
  globalThis.CustomEvent = class { constructor(type, options) { this.type=type;this.detail=options.detail; } };
  Object.defineProperty(globalThis, "navigator", { configurable:true, writable:true, value:{ languages:["ja-JP"], language:"ja-JP" } });
  try {
    const i18n = await import("../public/i18n.js?dynamic-locale-test");
    const samples = [
      ["前方秘匿性v2有効 — Olm Double Ratchetで鍵配送、Megolm鍵は1メッセージごとに更新",
        "Forward secrecy v2 enabled — keys delivered with Olm Double Ratchet; Megolm keys rotate for every message"],
      ["お知らせを削除しました。", "Announcement deleted."],
      ["保存ファイルの整合性を確認できませんでした。", "Could not verify the stored file's integrity."],
      ["報告を暗号化して送信しました。ご協力ありがとうございます。",
        "The report was encrypted and submitted. Thank you."]
    ];
    assert.equal(i18n.getLocale(), "ja");
    i18n.setLocale("en");
    assert.equal(saved.get("securechat-language"), "en");
    assert.equal(document.documentElement.lang, "en");
    for (const [japanese, english] of samples) {
      assert.equal(i18n.translateText(japanese), english);
      assert.equal(i18n.translateText(japanese, "ja"), japanese);
    }
    i18n.setLocale("ja");
    assert.equal(saved.get("securechat-language"), "ja");
    assert.equal(document.documentElement.lang, "ja");
    assert.equal(i18n.getLocale(), "ja");
    assert.equal(i18n.translateText(samples[0][1]), samples[0][0]);

    // Korean must not inherit the English fallback, and switching from an
    // already translated DOM value must restore the original source first.
    i18n.setLocale("ko");
    assert.equal(i18n.translateText("チャット"), "채팅");
    assert.equal(i18n.translateText("Chat"), "채팅");
    assert.equal(i18n.translateText("채팅", "ja"), "チャット");
    assert.equal(i18n.translateText("未ログイン"), "로그아웃 상태");
    assert.equal(i18n.translateText("채팅", "en"), "Chat");
    i18n.setLocale("en");
    assert.equal(i18n.translateText("채팅"), "Chat");
    i18n.setLocale("ja");
    assert.equal(i18n.translateText("Chat"), "チャット");
  } finally {
    for (const [key, descriptor] of Object.entries(previous)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
});


test("MutationObserver watches translatable attributes without self-triggering", async () => {
  const source = await readFile(new URL("../public/i18n.js", import.meta.url), "utf8");
  // Dynamically assigned placeholder/title/aria-label/alt on existing
  // elements must be translated too, so those attributes are observed.
  assert.match(source, /attributes:true, attributeFilter:\["placeholder","aria-label","title","alt"\]/);
  assert.match(source, /record\.type === "attributes"/);
  // Self-writes terminate: attributes are only written when the translation
  // differs, and translating an already-translated value is a no-op.
  assert.match(source, /if \(translated !== value\) element\.setAttribute\(attribute, translated\)/);
  const i18n = await import("../public/i18n.js?attribute-idempotency");
  for (const locale of ["en", "zh", "ko", "es"]) {
    for (const sample of ["メッセージを入力", "🎄 クリスマステーマをオフにする", "@aliceを連絡先から削除"]) {
      const once = i18n.translateText(sample, locale);
      assert.equal(i18n.translateText(once, locale), once, `${locale}: ${sample}`);
    }
  }
});


test("All keyed UI strings are present in every supported locale", async () => {
  const { translations, SUPPORTED_LOCALES } = await import("../public/i18n.js?locale-coverage-test");
  const expected = Object.keys(translations.ja).sort();
  for (const locale of SUPPORTED_LOCALES) {
    assert.deepEqual(Object.keys(translations[locale]).sort(), expected,
      `Locale ${locale} must define every keyed UI translation`);
  }
});


test("Localized UI aliases cover security and dynamic error messages in zh, ko, and es", async () => {
  const saved = new Map();
  const previous = {
    localStorage: Object.getOwnPropertyDescriptor(globalThis, "localStorage"),
    document: Object.getOwnPropertyDescriptor(globalThis, "document"),
    NodeFilter: Object.getOwnPropertyDescriptor(globalThis, "NodeFilter"),
    CustomEvent: Object.getOwnPropertyDescriptor(globalThis, "CustomEvent")
  };
  globalThis.localStorage = {
    getItem: key => saved.get(key) ?? null,
    setItem: (key, value) => saved.set(key, value)
  };
  globalThis.document = {
    documentElement: { lang:"ja" },
    querySelectorAll: () => [],
    createTreeWalker: () => ({ nextNode: () => false }),
    dispatchEvent: () => true
  };
  globalThis.NodeFilter = { SHOW_TEXT:4 };
  globalThis.CustomEvent = class { constructor(type, options) { this.type=type;this.detail=options.detail; } };
  try {
    const i18n = await import("../public/i18n.js?localized-alias-coverage");
    const samples = [
      ["サーバーに接続できません。通信状態を確認してください。", "zh", "无法连接服务器。请检查网络连接。"],
      ["サーバーに接続できません。通信状態を確認してください。", "ko", "서버에 연결할 수 없습니다. 네트워크 연결을 확인하세요."],
      ["サーバーに接続できません。通信状態を確認してください。", "es", "No se puede conectar con el servidor. Comprueba tu conexión."],
      ["端末一覧を取得できません: ", "zh", "无法获取设备列表："],
      ["端末一覧を取得できません: ", "ko", "기기 목록을 가져올 수 없습니다: "],
      ["端末一覧を取得できません: ", "es", "No se pudo obtener la lista de dispositivos: "]
    ];
    for (const [source, locale, expected] of samples) {
      const translated = i18n.translateText(source, locale);
      assert.equal(translated, expected, `${locale}: ${source}`);
      assert.equal(i18n.translateText(translated, "ja"), source,
        `Reverse translation must restore Japanese source for ${locale}`);
    }
    assert.equal(
      i18n.translateText("端末一覧を取得できません: timeout", "es"),
      "No se pudo obtener la lista de dispositivos: timeout"
    );
    const composed = i18n.translateText("端末一覧を取得できません: timeout", "es");
    assert.equal(i18n.translateText(composed, "ja"), "端末一覧を取得できません: timeout");
  } finally {
    for (const [key, descriptor] of Object.entries(previous)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
});


test("Every dynamic alias has a translation in Simplified Chinese, Korean, and Spanish", async () => {
  const { DYNAMIC_ALIASES, TEXT_ALIASES, LOCALIZED_DYNAMIC_ALIASES } =
    await import("../public/i18n.js?complete-dynamic-alias-coverage");
  const sourceKeys = Object.keys(DYNAMIC_ALIASES);
  assert.ok(sourceKeys.length > 0);
  for (const locale of ["zh", "ko", "es"]) {
    const covered = { ...TEXT_ALIASES[locale], ...LOCALIZED_DYNAMIC_ALIASES[locale] };
    const missing = sourceKeys.filter(key => typeof covered[key] !== "string" || !covered[key].length);
    assert.deepEqual(missing, [], `${locale} is missing dynamic aliases`);
    const untranslated = sourceKeys.filter(key => covered[key] === key);
    assert.deepEqual(untranslated, [], `${locale} contains untranslated dynamic aliases`);
  }
});


test("Every static text alias is defined for Simplified Chinese, Korean, and Spanish", async () => {
  const { TEXT_ALIASES } = await import("../public/i18n.js?static-alias-coverage");
  const sourceKeys = Object.keys(TEXT_ALIASES.en);
  assert.ok(sourceKeys.length > 0);
  for (const locale of ["zh", "ko", "es"]) {
    const missing = sourceKeys.filter(key =>
      typeof TEXT_ALIASES[locale]?.[key] !== "string" ||
      !TEXT_ALIASES[locale][key].length
    );
    assert.deepEqual(missing, [], `${locale} is missing static text aliases`);
  }
});


test("translateText results are unchanged by the reverse-map cache and memo", async () => {
  const i18n = await import("../public/i18n.js?translate-cache-golden");
  const samples = [
    ["送信", "ja", "送信"],
    ["送信", "en", "Send"],
    ["送信", "zh", "发送"],
    ["メッセージを入力", "en", "Type a message"],
    ["12 / 2000", "ja", "12 / 2000"],
    ["暗号化 · メッセージは1時間後に削除", "en", "Encrypted · Messages are deleted after 1 hour"],
    ["Send", "ja", "送信"],
    ["聊天", "ja", "チャット"],
    ["今月の残りクレジット: 42", "en", "Credits remaining this month: 42"],
    ["こんにちは", "en", "こんにちは"],
  ];
  for (const [source, locale, expected] of samples) {
    assert.equal(i18n.translateText(source, locale), expected, `${locale}: ${source}`);
    // Second call hits the memo and must return the identical result.
    assert.equal(i18n.translateText(source, locale), expected, `memo ${locale}: ${source}`);
  }
});

test("MutationObserver translates only changed nodes, not the whole document", async () => {
  const source = await readFile(new URL("../public/i18n.js", import.meta.url), "utf8");
  const observerSection = source.slice(source.indexOf("new MutationObserver"));
  assert.match(observerSection, /record\.addedNodes/);
  assert.match(observerSection, /record\.type === "characterData"/);
  assert.doesNotMatch(observerSection, /applyTextAliases\(document\)/);
  // Reverse lookup tables are built once at module level, not per call.
  assert.match(source, /const REVERSE_LOCALE_ALIASES = new Map\(\)/);
  const translateBody = source.slice(source.indexOf("function translateTextUncached"));
  assert.doesNotMatch(translateBody, /new Map\(\)/);
});

test("Repeated translateText calls stay fast (typing must not freeze)", async () => {
  const i18n = await import("../public/i18n.js?translate-perf");
  const samples = ["送信", "メッセージを入力", "12 / 2000", "ログイン", "検索"];
  const started = performance.now();
  for (let i = 0; i < 400; i++) {
    for (const sample of samples) i18n.translateText(sample, "ja");
  }
  const elapsed = performance.now() - started;
  // Before the fix this took over 2 seconds (full reverse-map rebuild per
  // call); the bound is deliberately generous for slow CI machines.
  assert.ok(elapsed < 500, `2000 translateText calls took ${elapsed.toFixed(1)}ms`);
});

test("Previously untranslated feature strings translate in every locale", async () => {
  const i18n = await import("../public/i18n.js?feature-coverage");
  const kana = /[\u3040-\u30fa\u30fc-\u30ff]/;
  const samples = [
    // groups / SAS / QR verification
    "グループを作成", "@alice との本人確認（SAS照合）",
    // settings / linked services
    "連携中のサービス", "プロフィール画像",
    // Christmas Fair / seasonal theme
    "🎄 クリスマステーマ: オン", "🎍 年越しテーマをオフにする", "🎍 新年まで 42",
    // device sync / key states
    "この端末を失効しますか？既に保存・複製されたデータは遠隔消去されません。", "未読 5",
    // server error messages shown as toasts
    "ユーザーIDまたはパスワードが正しくありません。",
    "メッセージは2,000文字以内にしてください。",
    "グループは前方秘匿性v2専用です。",
    // admin diagnostics
    "総合判定", "診断項目", "要確認"
  ];
  for (const locale of ["en", "zh", "ko", "es"]) {
    for (const sample of samples) {
      const translated = i18n.translateText(sample, locale);
      assert.notEqual(translated, sample, `${locale} left untranslated: ${sample}`);
      assert.doesNotMatch(translated, kana, `${locale} left kana: ${sample} -> ${translated}`);
    }
  }
});

test("ja -> locale -> ja round-trip restores Japanese (no leftover translation)", async () => {
  const i18n = await import("../public/i18n.js?round-trip");
  const samples = [
    "グループを作成", "連携中のサービス", "🎄 クリスマステーマ: オン",
    "ユーザーIDまたはパスワードが正しくありません。", "総合判定",
    "メッセージは2,000文字以内にしてください。"
  ];
  for (const locale of ["en", "zh", "ko", "es"]) {
    for (const sample of samples) {
      const back = i18n.translateText(i18n.translateText(sample, locale), "ja");
      assert.match(back, /[\u3040-\u30ff\u3400-\u9fff]/,
        `${locale} round-trip lost Japanese: ${sample} -> ${back}`);
    }
  }
  // Exact restoration for representative strings.
  assert.equal(i18n.translateText(i18n.translateText("総合判定", "en"), "ja"), "総合判定");
  assert.equal(i18n.translateText(i18n.translateText("🎄 クリスマステーマ: オン", "en"), "ja"),
    "🎄 クリスマステーマ: オン");
});
