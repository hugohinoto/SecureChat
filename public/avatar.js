export const AVATAR_KEYS = Object.freeze(["blue", "violet", "mint", "amber", "rose", "graphite"]);
export const DEFAULT_AVATAR_KEY = "blue";

export function normalizeAvatarKey(value) {
  return AVATAR_KEYS.includes(value) ? value : DEFAULT_AVATAR_KEY;
}

export function renderAvatar(element, value, fallback = "U") {
  if (!element) return;
  const key = normalizeAvatarKey(value);
  const image = document.createElement("img");
  image.src = "/avatars/" + key + ".svg";
  image.alt = "";
  image.decoding = "async";
  image.draggable = false;
  image.setAttribute("aria-hidden", "true");
  image.addEventListener("error", () => {
    element.replaceChildren(document.createTextNode(String(fallback || "U").slice(0, 2)));
    element.classList.remove("has-avatar-image");
  }, { once:true });
  element.replaceChildren(image);
  element.dataset.avatarKey = key;
  element.classList.add("has-avatar-image");
}
