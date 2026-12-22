// SecureChat Christmas theme (visual only).
//
// Auto-enables every year from Dec 20 to Dec 26 (Asia/Tokyo). The user can
// force it on/off with the 🎄 toggle; the choice is kept in localStorage
// only (nothing is sent to or stored on the server). This module never
// touches chat, crypto, auth, or network code.

export const CHRISTMAS_STORAGE_KEY = "securechat-christmas-theme";
export const CHRISTMAS_START_DAY = 20;
export const CHRISTMAS_END_DAY = 26;

/** True when `date` falls on Dec 20-26 in Asia/Tokyo. */
export function isChristmasSeason(date = new Date()) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Tokyo",
    month: "numeric",
    day: "numeric"
  }).formatToParts(date);
  const month = Number(parts.find(part => part.type === "month")?.value);
  const day = Number(parts.find(part => part.type === "day")?.value);
  return month === 12 && day >= CHRISTMAS_START_DAY && day <= CHRISTMAS_END_DAY;
}

/**
 * Resolve whether the theme should be on.
 * stored: "on" | "off" | anything else (= auto, follow the season).
 */
export function resolveChristmasTheme(stored, date = new Date()) {
  if (stored === "on") return true;
  if (stored === "off") return false;
  return isChristmasSeason(date);
}

function readStoredChoice() {
  try {
    return window.localStorage.getItem(CHRISTMAS_STORAGE_KEY);
  } catch {
    return null;
  }
}

function storeChoice(value) {
  try {
    window.localStorage.setItem(CHRISTMAS_STORAGE_KEY, value);
  } catch {
    // Private mode etc.: the toggle still works for this page view.
  }
}

const BULB_COUNT = 28;
let snowCleanup = null;

function buildGarland() {
  const garland = document.createElement("div");
  garland.className = "christmas-garland";
  garland.setAttribute("aria-hidden", "true");
  for (let i = 0; i < BULB_COUNT; i += 1) {
    const bulb = document.createElement("span");
    bulb.className = "christmas-bulb";
    garland.append(bulb);
  }
  return garland;
}

function buildGreeting(className) {
  const greeting = document.createElement("div");
  greeting.className = `christmas-greeting ${className}`;
  const title = document.createElement("strong");
  title.textContent = "🎄 メリークリスマス！";
  const sub = document.createElement("span");
  sub.textContent = "Merry Christmas · 12/20–12/26 期間限定テーマ";
  greeting.append(title, sub);
  return greeting;
}

function buildSantaHat() {
  const hat = document.createElement("span");
  hat.className = "christmas-hat";
  hat.setAttribute("aria-hidden", "true");
  return hat;
}

function startSnow() {
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return null;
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
    // Keep it light on phones: roughly one flake per 16px of width, capped.
    const count = Math.max(24, Math.min(90, Math.round(width / 16)));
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

function removeDecorations() {
  document
    .querySelectorAll(".christmas-garland, .christmas-greeting, .christmas-hat")
    .forEach(node => node.remove());
  if (snowCleanup) {
    snowCleanup();
    snowCleanup = null;
  }
}

function addDecorations() {
  removeDecorations();
  document.body.append(buildGarland());

  const brand = document.querySelector(".workspace-sidebar .brand");
  if (brand) brand.after(buildGreeting("christmas-greeting-sidebar"));

  const authDescription = document.querySelector(".auth-card .auth-description");
  if (authDescription) authDescription.after(buildGreeting("christmas-greeting-auth"));

  document
    .querySelectorAll(".brand-mark, .auth-brand-mark")
    .forEach(mark => mark.append(buildSantaHat()));

  snowCleanup = startSnow();
}

function buildToggle(onToggle) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "christmas-toggle";
  button.addEventListener("click", onToggle);
  return button;
}

function initChristmasTheme() {
  let enabled = resolveChristmasTheme(readStoredChoice());
  const toggles = [];

  const render = () => {
    document.documentElement.classList.toggle("christmas-theme", enabled);
    if (enabled) addDecorations();
    else removeDecorations();
    for (const toggle of toggles) {
      toggle.setAttribute("aria-pressed", String(enabled));
      toggle.textContent = enabled
        ? "🎄 クリスマステーマ: オン"
        : "🎄 クリスマステーマ: オフ";
      toggle.title = enabled
        ? "クリスマステーマをオフにする"
        : "クリスマステーマをオンにする（期間外プレビュー）";
    }
  };

  const onToggle = () => {
    enabled = !enabled;
    storeChoice(enabled ? "on" : "off");
    render();
  };

  // Toggle lives in the workspace sidebar and on the login card so it can
  // be switched off (or previewed out of season) from either screen.
  const languageControl = document.querySelector(".workspace-sidebar .language-control");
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

  render();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initChristmasTheme, { once: true });
  } else {
    initChristmasTheme();
  }
}
