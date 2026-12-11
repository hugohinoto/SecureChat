const $ = (id) => document.getElementById(id);
const log = (value) => {
  const stamp = new Date().toLocaleTimeString();
  $("log").textContent = stamp + " " + (typeof value === "string" ? value : JSON.stringify(value, null, 2)) + "\n\n" + $("log").textContent;
};
async function api(path, {method="GET",body}={}) {
  const response = await fetch(path, {
    method, credentials:"same-origin", cache:"no-store",
    headers: body === undefined ? {Accept:"application/json"} : {Accept:"application/json","Content-Type":"application/json"},
    ...(body === undefined ? {} : {body:JSON.stringify(body)})
  });
  const data = response.status === 204 ? {} : await response.json().catch(()=>({}));
  if (!response.ok) {
    const error = new Error(data.error || "HTTP_"+response.status);
    error.code = data.error || "HTTP_"+response.status;
    throw error;
  }
  return data;
}
function showAuth(userId) { $("authState").textContent = userId ? "ログイン中: "+userId : "未ログイン"; }
async function registerOrLogin(path) {
  const body = {userId:$("userId").value.trim().toLowerCase(),password:$("password").value};
  if (path.endsWith("/register")) body.invitationCode = $("inviteCode").value.trim();
  const result = await api(path,{method:"POST",body});
  showAuth(body.userId);
  $("inviteCode").value = "";
  log(result);
  await refresh();
}
$("register").addEventListener("click",async()=>{try{await registerOrLogin("/api/auth/register");}catch(e){log({step:"register",error:e.code});}});
$("login").addEventListener("click",async()=>{try{await registerOrLogin("/api/auth/login");}catch(e){log({step:"login",error:e.code});}});
$("logout").addEventListener("click",async()=>{try{await api("/api/auth/logout",{method:"POST",body:{}});showAuth(null);log("ログアウトしました。");}catch(e){log({step:"logout",error:e.code});}});
$("createInvite").addEventListener("click",async()=>{
  try{
    const result=await api("/api/staging/christmas/invites",{method:"POST",body:{}});
    $("inviteOutput").textContent=result.invitationCode;
    log({step:"invite-created",expiresAt:new Date(result.expiresAt).toLocaleString("ja-JP",{timeZone:"Asia/Tokyo"})});
  }catch(e){log({step:"invite",error:e.code});}
});
async function refresh(){
  try{
    const s=await api("/api/staging/christmas/status");
    $("referrals").textContent=s.referralCount+" / "+s.referralTarget;
    $("bonus").textContent=s.christmasBalance+" / "+s.christmasGrantedCredits;
    $("monthly").textContent=s.monthlyBalance+" / "+s.monthlyGranted;
    $("expiry").textContent=s.christmasExpiresAt?new Date(s.christmasExpiresAt).toLocaleString("ja-JP",{timeZone:"Asia/Tokyo"}):"—";
    $("awardState").textContent=s.christmasGranted?"100クレジット付与済み":(s.referralCount>=5?"付与処理を確認してください":"あと"+Math.max(0,5-s.referralCount)+"人の登録が必要です");
    return s;
  }catch(e){log({step:"status",error:e.code});return null;}
}
$("refresh").addEventListener("click",refresh);
$("spend").addEventListener("click",async()=>{
  try{
    const result=await api("/api/staging/christmas/spend",{method:"POST",body:{
      credits:Number($("spendAmount").value),
      operationType:$("operationType").value,
      requestId:crypto.randomUUID()
    }});
    log({step:"spend",result});
    await refresh();
  }catch(e){log({step:"spend",error:e.code});}
});
$("expire").addEventListener("click",async()=>{
  try{
    const result=await api("/api/staging/christmas/expire",{method:"POST",body:{at:"2027-01-01T00:00:00+09:00"}});
    log({step:"expiry-simulation",result});
    await refresh();
  }catch(e){log({step:"expiry-simulation",error:e.code});}
});
(async()=>{
  try{
    const me=await api("/api/auth/me");
    if(me.authenticated){$("authState").textContent="ログイン中: "+me.user.userId;await refresh();}
  }catch(e){log({step:"session-check",error:e.code||e.message});}
})();
