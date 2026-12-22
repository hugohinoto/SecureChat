// SecureChat seasonal themes (visual only).
//
// Christmas auto-enables every year Dec 20-26 and New Year Dec 27-Jan 3
// (Asia/Tokyo). A manual toggle choice is stored in localStorage only,
// tagged with its season, so it never leaks into the next season: when the
// season changes the theme returns to automatic. The legacy
// "securechat-christmas-theme" on/off value is honoured only inside the
// Christmas season and migrated; a stale legacy "on" outside the season is
// ignored, so Christmas never lingers past Dec 26. Nothing is sent to or
// stored on the server, and this module never touches chat, crypto, auth,
// or network code.
//
// Preview outside the season (session only, never stored):
//   ?theme-preview=christmas | newyear | newyear-fireworks

export const CHRISTMAS_STORAGE_KEY = "securechat-christmas-theme";
export const SEASON_STORAGE_KEY = "securechat-season-theme";
export const CHRISTMAS_START_DAY = 20;
export const CHRISTMAS_END_DAY = 26;

const JST_OFFSET_MS = 9 * 60 * 60 * 1000;

/** Calendar parts of `date` in Asia/Tokyo. */
export function jstParts(date = new Date()) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Tokyo",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "numeric",
    second: "numeric",
    hourCycle: "h23"
  }).formatToParts(date);
  const get = type => Number(parts.find(part => part.type === type)?.value);
  return {
    month: get("month"),
    day: get("day"),
    hour: get("hour") % 24,
    minute: get("minute"),
    second: get("second")
  };
}

/** "christmas" (Dec 20-26), "newyear" (Dec 27-Jan 3), or null, in JST. */
export function getSeason(date = new Date()) {
  const { month, day } = jstParts(date);
  if (month === 12 && day >= CHRISTMAS_START_DAY && day <= CHRISTMAS_END_DAY) {
    return "christmas";
  }
  if ((month === 12 && day >= 27) || (month === 1 && day <= 3)) {
    return "newyear";
  }
  return null;
}

export function isChristmasSeason(date = new Date()) {
  return getSeason(date) === "christmas";
}

export function isNewYearSeason(date = new Date()) {
  return getSeason(date) === "newyear";
}

/** The next season to preview while out of season. */
export function upcomingSeason(date = new Date()) {
  const { month, day } = jstParts(date);
  // New Year starts the moment Christmas ends, so the only out-of-season
  // gap is Jan 4 - Dec 19, whose next season is Christmas.
  if (month === 12 && day > CHRISTMAS_END_DAY) return "newyear";
  return "christmas";
}

function parseStoredChoice(stored) {
  if (!stored || typeof stored !== "string") return null;
  try {
    const parsed = JSON.parse(stored);
    if (
      (parsed?.season === "christmas" || parsed?.season === "newyear") &&
      (parsed?.choice === "on" || parsed?.choice === "off")
    ) {
      return parsed;
    }
  } catch {
    // Not JSON: fall through to null (automatic).
  }
  return null;
}

/**
 * Resolve the active seasonal theme.
 * stored: JSON string {season, choice} under SEASON_STORAGE_KEY.
 * legacyStored: "on" | "off" | anything else under the old Christmas key.
 * A manual choice applies only inside its own season. The legacy value is
 * honoured only inside the Christmas season. Otherwise automatic.
 * Returns { season, enabled } where season is the season to render when
 * enabled (the current season, or the upcoming one for preview labelling).
 */
export function resolveSeasonTheme(stored, legacyStored, date = new Date()) {
  const season = getSeason(date);
  const choice = parseStoredChoice(stored);
  if (season && choice && choice.season === season) {
    return { season, enabled: choice.choice === "on" };
  }
  if (season === "christmas" && (legacyStored === "on" || legacyStored === "off")) {
    return { season, enabled: legacyStored === "on" };
  }
  if (season) return { season, enabled: true };
  return { season: upcomingSeason(date), enabled: false };
}

/**
 * Backwards-compatible helper: is the Christmas theme on?
 * A legacy "on" no longer forces Christmas outside Dec 20-26.
 */
export function resolveChristmasTheme(stored, date = new Date()) {
  const resolved = resolveSeasonTheme(null, stored, date);
  return resolved.enabled && resolved.season === "christmas";
}

/** Greeting copy for a season on a given date. */
export function greetingFor(season, date = new Date()) {
  if (season === "christmas") {
    return {
      title: "🎄 メリークリスマス！",
      sub: "Merry Christmas · 12/20–12/26 期間限定テーマ"
    };
  }
  const { month, day } = jstParts(date);
  if (month === 12 && day === 31) {
    return { title: "🔔 大晦日ですね", sub: "よいお年を · 年越しテーマ 12/27–1/3" };
  }
  if (month === 1 && day <= 3) {
    return {
      title: "🎍 あけましておめでとうございます",
      sub: "Happy New Year · 年越しテーマ 12/27–1/3"
    };
  }
  return { title: "🎍 よいお年を", sub: "年越しテーマ 12/27–1/3" };
}

/**
 * Fireworks window: Dec 31 23:59:00 JST (countdown) through
 * Jan 1 00:05:00 JST (exclusive). Returns null outside the window.
 */
export function fireworksState(date = new Date()) {
  const { month, day, hour, minute, second } = jstParts(date);
  if (month === 12 && day === 31 && hour === 23 && minute === 59) {
    return { phase: "countdown", secondsRemaining: 60 - second };
  }
  if (month === 1 && day === 1 && hour === 0 && minute < 5) {
    return { phase: "celebration", secondsRemaining: 0 };
  }
  return null;
}

/** Milliseconds until the next JST midnight (season boundary check). */
export function msUntilNextJstMidnight(date = new Date()) {
  const jst = new Date(date.getTime() + JST_OFFSET_MS);
  const nextMidnightUtc =
    Date.UTC(jst.getUTCFullYear(), jst.getUTCMonth(), jst.getUTCDate() + 1) -
    JST_OFFSET_MS;
  return Math.max(250, nextMidnightUtc - date.getTime() + 250);
}

function readStored(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStored(key, value) {
  try {
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    // Private mode etc.: the toggle still works for this page view.
  }
}

const BULB_COUNT = 28;
let snowCleanup = null;
let fireworksCleanup = null;

function prefersReducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function buildGarland(season) {
  const garland = document.createElement("div");
  garland.className = `christmas-garland ${season}-garland`;
  garland.setAttribute("aria-hidden", "true");
  for (let i = 0; i < BULB_COUNT; i += 1) {
    const bulb = document.createElement("span");
    bulb.className = "christmas-bulb";
    garland.append(bulb);
  }
  return garland;
}

function buildGreeting(season, className, date) {
  const greeting = document.createElement("div");
  greeting.className = `christmas-greeting ${season}-greeting ${className}`;
  const copy = greetingFor(season, date);
  const title = document.createElement("strong");
  title.textContent = copy.title;
  const sub = document.createElement("span");
  sub.textContent = copy.sub;
  greeting.append(title, sub);
  return greeting;
}

function buildSantaHat() {
  const hat = document.createElement("span");
  hat.className = "christmas-hat";
  hat.setAttribute("aria-hidden", "true");
  return hat;
}

function buildNewYearRing() {
  const ring = document.createElement("span");
  ring.className = "newyear-ring";
  ring.setAttribute("aria-hidden", "true");
  return ring;
}

function startSnow(season) {
  if (prefersReducedMotion()) return null;
  const canvas = document.createElement("canvas");
  canvas.className = "christmas-snow";
  canvas.setAttribute("aria-hidden", "true");
  document.body.append(canvas);
  const context = canvas.getContext("2d");
  if (!context) {
    canvas.remove();
    return null;
  }

  let width = 0;
  let height = 0;
  let flakes = [];
  let frame = 0;
  let running = true;

  const resize = () => {
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = width;
    canvas.height = height;
    // Keep it light on phones. New Year snow is sparser and quieter.
    const count =
      season === "newyear"
        ? Math.max(14, Math.min(48, Math.round(width / 28)))
        : Math.max(24, Math.min(90, Math.round(width / 16)));
    flakes = Array.from({ length: count }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      radius: 1 + Math.random() * 2.4,
      speed: 0.35 + Math.random() * 0.9,
      sway: Math.random() * Math.PI * 2,
      swaySpeed: 0.004 + Math.random() * 0.012,
      opacity: 0.35 + Math.random() * 0.6
    }));
  };

  const tick = () => {
    if (!running) return;
    context.clearRect(0, 0, width, height);
    context.fillStyle = "#ffffff";
    for (const flake of flakes) {
      flake.y += flake.speed;
      flake.sway += flake.swaySpeed;
      flake.x += Math.sin(flake.sway) * 0.4;
      if (flake.y > height + 4) {
        flake.y = -4;
        flake.x = Math.random() * width;
      }
      if (flake.x > width + 4) flake.x = -4;
      if (flake.x < -4) flake.x = width + 4;
      context.globalAlpha = flake.opacity;
      context.beginPath();
      context.arc(flake.x, flake.y, flake.radius, 0, Math.PI * 2);
      context.fill();
    }
    context.globalAlpha = 1;
    frame = window.requestAnimationFrame(tick);
  };

  const onVisibility = () => {
    if (document.hidden) {
      running = false;
      window.cancelAnimationFrame(frame);
    } else if (!running) {
      running = true;
      frame = window.requestAnimationFrame(tick);
    }
  };

  resize();
  frame = window.requestAnimationFrame(tick);
  window.addEventListener("resize", resize);
  document.addEventListener("visibilitychange", onVisibility);

  return () => {
    running = false;
    window.cancelAnimationFrame(frame);
    window.removeEventListener("resize", resize);
    document.removeEventListener("visibilitychange", onVisibility);
    canvas.remove();
  };
}

const FIREWORK_COLORS = ["#ffd97a", "#fff3c4", "#f7b2c4", "#9db8ff", "#ffffff"];

/**
 * Fireworks + countdown overlay. `demo` runs a short preview sequence
 * (10s countdown, then celebration) for out-of-season checking; otherwise
 * the real Dec 31 23:59 - Jan 1 00:05 JST window drives it. The overlay
 * never intercepts input, stops while the tab is hidden, and reduced
 * motion gets the countdown text only, with no canvas animation.
 */
function startFireworks({ demo = false } = {}) {
  const overlay = document.createElement("div");
  overlay.className = "newyear-countdown";
  overlay.setAttribute("aria-hidden", "true");
  document.body.append(overlay);

  const reduced = prefersReducedMotion();
  let canvas = null;
  let context = null;
  if (!reduced) {
    canvas = document.createElement("canvas");
    canvas.className = "newyear-fireworks";
    canvas.setAttribute("aria-hidden", "true");
    document.body.append(canvas);
    context = canvas.getContext("2d");
    if (!context) {
      canvas.remove();
      canvas = null;
    }
  }

  let width = 0;
  let height = 0;
  let particles = [];
  let frame = 0;
  let timer = 0;
  let running = true;
  let lastBurst = 0;
  const startedAt = Date.now();

  const resize = () => {
    if (!canvas) return;
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = width;
    canvas.height = height;
  };

  const burst = now => {
    if (!context || particles.length > 220) return;
    const cx = width * (0.15 + Math.random() * 0.7);
    const cy = height * (0.12 + Math.random() * 0.35);
    const color = FIREWORK_COLORS[Math.floor(Math.random() * FIREWORK_COLORS.length)];
    const count = 26;
    for (let i = 0; i < count; i += 1) {
      const angle = (i / count) * Math.PI * 2 + Math.random() * 0.15;
      const speed = 1.2 + Math.random() * 2.6;
      particles.push({
        x: cx,
        y: cy,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        life: 1,
        decay: 0.008 + Math.random() * 0.01,
        color
      });
    }
    lastBurst = now;
  };

  const currentState = () => {
    if (!demo) return fireworksState(new Date());
    const elapsed = (Date.now() - startedAt) / 1000;
    if (elapsed < 10) {
      return { phase: "countdown", secondsRemaining: Math.ceil(10 - elapsed) };
    }
    if (elapsed < 40) return { phase: "celebration", secondsRemaining: 0 };
    return null;
  };

  const tick = now => {
    if (!running) return;
    const state = currentState();
    if (!state) {
      overlay.textContent = "";
      if (context) context.clearRect(0, 0, width, height);
      timer = window.setTimeout(() => {
        if (running) frame = window.requestAnimationFrame(tick);
      }, 1000);
      return;
    }
    overlay.textContent =
      state.phase === "countdown"
        ? `🎍 新年まで ${state.secondsRemaining}`
        : "🎍 あけましておめでとうございます";
    if (context) {
      context.clearRect(0, 0, width, height);
      if (state.phase === "celebration" && now - lastBurst > 650) burst(now);
      particles = particles.filter(particle => particle.life > 0);
      for (const particle of particles) {
        particle.x += particle.vx;
        particle.y += particle.vy;
        particle.vy += 0.03;
        particle.vx *= 0.99;
        particle.life -= particle.decay;
        context.globalAlpha = Math.max(0, particle.life);
        context.fillStyle = particle.color;
        context.beginPath();
        context.arc(particle.x, particle.y, 2, 0, Math.PI * 2);
        context.fill();
      }
      context.globalAlpha = 1;
    }
    frame = window.requestAnimationFrame(tick);
  };

  const onVisibility = () => {
    if (document.hidden) {
      running = false;
      window.cancelAnimationFrame(frame);
      window.clearTimeout(timer);
    } else if (!running) {
      running = true;
      frame = window.requestAnimationFrame(tick);
    }
  };

  resize();
  frame = window.requestAnimationFrame(tick);
  window.addEventListener("resize", resize);
  document.addEventListener("visibilitychange", onVisibility);

  return () => {
    running = false;
    window.cancelAnimationFrame(frame);
    window.clearTimeout(timer);
    window.removeEventListener("resize", resize);
    document.removeEventListener("visibilitychange", onVisibility);
    overlay.remove();
    if (canvas) canvas.remove();
  };
}

function removeDecorations() {
  document
    .querySelectorAll(
      ".christmas-garland, .christmas-greeting, .christmas-hat, .newyear-ring"
    )
    .forEach(node => node.remove());
  if (snowCleanup) {
    snowCleanup();
    snowCleanup = null;
  }
  if (fireworksCleanup) {
    fireworksCleanup();
    fireworksCleanup = null;
  }
}

function addDecorations(season, { fireworksDemo = false } = {}) {
  removeDecorations();
  document.body.append(buildGarland(season));

  const brand = document.querySelector(".workspace-sidebar .brand");
  if (brand) brand.after(buildGreeting(season, "christmas-greeting-sidebar"));

  const authDescription = document.querySelector(".auth-card .auth-description");
  if (authDescription) {
    authDescription.after(buildGreeting(season, "christmas-greeting-auth"));
  }

  document.querySelectorAll(".brand-mark, .auth-brand-mark").forEach(mark => {
    mark.append(season === "christmas" ? buildSantaHat() : buildNewYearRing());
  });

  snowCleanup = startSnow(season);
  if (season === "newyear") {
    fireworksCleanup = startFireworks({ demo: fireworksDemo });
  }
}

function buildToggle(onToggle) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "christmas-toggle";
  button.addEventListener("click", onToggle);
  return button;
}

const SEASON_LABEL = {
  christmas: "🎄 クリスマステーマ",
  newyear: "🎍 年越しテーマ"
};

function initSeasonTheme() {
  // One-time migration: a legacy choice inside the Christmas season is
  // rewritten in the season-tagged format; outside the season it is
  // dropped so a stale "on" cannot resurrect Christmas.
  const legacy = readStored(CHRISTMAS_STORAGE_KEY);
  if (legacy === "on" || legacy === "off") {
    if (getSeason() === "christmas" && !readStored(SEASON_STORAGE_KEY)) {
      writeStored(
        SEASON_STORAGE_KEY,
        JSON.stringify({ season: "christmas", choice: legacy })
      );
    }
    writeStored(CHRISTMAS_STORAGE_KEY, null);
  }

  const previewParam = new URLSearchParams(window.location.search).get(
    "theme-preview"
  );
  const previewSeason =
    previewParam === "christmas" || previewParam === "newyear"
      ? previewParam
      : previewParam === "newyear-fireworks"
        ? "newyear"
        : null;
  const fireworksDemo = previewParam === "newyear-fireworks";

  let sessionPreview = previewSeason
    ? { season: previewSeason, enabled: true }
    : null;
  let previewBaseSeason = getSeason();
  let lastRenderKey = null;
  let state = sessionPreview ?? resolveSeasonTheme(readStored(SEASON_STORAGE_KEY), null);
  const toggles = [];
  let midnightTimer = 0;

  const render = () => {
    document.documentElement.classList.toggle(
      "christmas-theme",
      state.enabled && state.season === "christmas"
    );
    document.documentElement.classList.toggle(
      "newyear-theme",
      state.enabled && state.season === "newyear"
    );
    const renderKey = state.enabled
      ? `${state.season}:${greetingFor(state.season).title}:${fireworksDemo}`
      : "off";
    if (renderKey !== lastRenderKey) {
      lastRenderKey = renderKey;
      if (state.enabled) addDecorations(state.season, { fireworksDemo });
      else removeDecorations();
    }
    const inSeason = getSeason() === state.season;
    for (const toggle of toggles) {
      toggle.setAttribute("aria-pressed", String(state.enabled));
      toggle.textContent = `${SEASON_LABEL[state.season]}: ${
        state.enabled ? "オン" : "オフ"
      }${inSeason ? "" : "（プレビュー）"}`;
      toggle.title = state.enabled
        ? `${SEASON_LABEL[state.season]}をオフにする`
        : `${SEASON_LABEL[state.season]}をオンにする${
            inSeason ? "" : "（期間外プレビュー）"
          }`;
    }
  };

  const refresh = () => {
    // Season boundaries clear any session preview and return to the
    // stored/automatic resolution for the new season.
    if (sessionPreview && getSeason() !== previewBaseSeason) {
      sessionPreview = null;
    }
    state =
      sessionPreview ?? resolveSeasonTheme(readStored(SEASON_STORAGE_KEY), null);
    render();
    scheduleMidnight();
  };

  const scheduleMidnight = () => {
    window.clearTimeout(midnightTimer);
    midnightTimer = window.setTimeout(refresh, msUntilNextJstMidnight());
  };

  const onToggle = () => {
    const currentSeason = getSeason();
    if (currentSeason && state.season === currentSeason && !sessionPreview) {
      // In season: persist the choice for this season only.
      const enabled = !state.enabled;
      writeStored(
        SEASON_STORAGE_KEY,
        JSON.stringify({ season: currentSeason, choice: enabled ? "on" : "off" })
      );
      state = { season: currentSeason, enabled };
    } else {
      // Out of season (or previewing): session-only preview, never stored,
      // so it cannot linger into a later season.
      previewBaseSeason = currentSeason;
      sessionPreview = { season: state.season, enabled: !state.enabled };
      state = sessionPreview;
    }
    render();
  };

  // Toggle lives in the workspace sidebar and on the login card so it can
  // be switched off (or previewed out of season) from either screen.
  const languageControl = document.querySelector(
    ".workspace-sidebar .language-control"
  );
  if (languageControl) {
    const toggle = buildToggle(onToggle);
    languageControl.before(toggle);
    toggles.push(toggle);
  }
  const authTabs = document.querySelector(".auth-card .auth-tabs");
  if (authTabs) {
    const toggle = buildToggle(onToggle);
    toggle.classList.add("christmas-toggle-auth");
    authTabs.before(toggle);
    toggles.push(toggle);
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refresh();
  });

  render();
  scheduleMidnight();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSeasonTheme, { once: true });
  } else {
    initSeasonTheme();
  }
}
