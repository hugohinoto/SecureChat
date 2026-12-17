// Staged Crypto v2 rollout mode.
//
//   off      - v2 API disabled; v1 only (current production default)
//   optional - v2 API enabled; conversations may move to v2 once both sides
//              are ready, but v1 sending remains available as a fallback so
//              chat never stops during migration
//   required - v2 mandatory; v1 sending is rejected
//
// SECURECHAT_CRYPTO_V2_MODE takes precedence when set to a valid value.
// The legacy SECURECHAT_CRYPTO_V2_ENABLED="true" keeps its historical
// meaning (required) so existing deployments do not silently change.
export function cryptoV2Mode(env) {
  const mode = env?.SECURECHAT_CRYPTO_V2_MODE;
  if (mode === "off" || mode === "optional" || mode === "required") return mode;
  return env?.SECURECHAT_CRYPTO_V2_ENABLED === "true" ? "required" : "off";
}

export function cryptoV2Enabled(env) {
  return cryptoV2Mode(env) !== "off";
}

export function cryptoV2Required(env) {
  return cryptoV2Mode(env) === "required";
}
