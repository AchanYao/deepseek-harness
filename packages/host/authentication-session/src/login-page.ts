/**
 * Self-contained HTML login page rendered with strict per-request nonce CSP.
 * Zero dependency on authenticated application bundles or /plugins/* routes.
 * @module @deepseek-ai/dsh-host-authentication-session/login-page
 */

import { randomBytes } from 'node:crypto'

/** Options controlling rendered login page state and locale. */
export interface LoginPageOptions {
  /** Whether at least one user account exists; false renders Fail-Closed setup instructions. */
  readonly initialized: boolean
  /** Accept-Language header used to choose initial zh/en presentation. */
  readonly acceptLanguage?: string | undefined
}

/** Rendered login document together with its per-request CSP header. */
export interface RenderedLoginPage {
  readonly html: string
  readonly csp: string
}

function preferChinese(acceptLanguage: string | undefined): boolean {
  if (typeof acceptLanguage !== 'string') return false
  return /^zh\b|,\s*zh\b/iu.test(acceptLanguage)
}

function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function escapeJsonForScript(value: unknown): string {
  return JSON.stringify(value)
    .replaceAll('<', '\\u003c')
    .replaceAll('>', '\\u003e')
    .replaceAll('&', '\\u0026')
    .replaceAll('\u2028', '\\u2028')
    .replaceAll('\u2029', '\\u2029')
}

const LOGIN_COPY = {
  zh: {
    title: '登录 DeepSeek Harness',
    subtitle: '使用本机账号凭据建立受保护会话',
    username: '用户名',
    usernamePlaceholder: '请输入用户名',
    password: '密码',
    passwordPlaceholder: '请输入密码',
    showPassword: '显示密码',
    hidePassword: '隐藏密码',
    signIn: '登录',
    signingIn: '正在验证…',
    totpTitle: '二步验证',
    totpSubtitle: '请输入验证器中的 6 位动态验证码，或输入一次性恢复码',
    totpCode: '验证码 / 恢复码',
    totpPlaceholder: '6 位数字或恢复码',
    verify: '验证并登录',
    verifying: '正在验证…',
    back: '返回重新输入账号',
    uninitializedTitle: '尚未配置登录凭据（安全锁定）',
    uninitializedBody: '当前服务未初始化任何用户账号，所有登录与受保护接口均保持拒绝状态。请在本机终端运行以下命令创建管理员账号后刷新页面',
    uninitializedCmd: 'dsh auth set-user <username>',
    copyCmd: '复制命令',
    copiedCmd: '已复制',
    invalidCredentials: '用户名或密码错误',
    invalidTotp: '验证码无效或已过期，请重试',
    challengeExpired: '二步验证已超时或尝试次数过多，请重新登录',
    rateLimited: '登录尝试过于频繁，请稍后再试',
    rateLimitedSeconds: '登录尝试过于频繁，请在 {seconds} 秒后重试',
    authBusy: '登录服务繁忙，请稍后重试',
    networkError: '网络请求失败，请检查服务是否在线后重试',
    langSwitch: 'English',
  },
  en: {
    title: 'Sign in to DeepSeek Harness',
    subtitle: 'Authenticate with your local account credentials to start a protected session.',
    username: 'Username',
    usernamePlaceholder: 'Enter username',
    password: 'Password',
    passwordPlaceholder: 'Enter password',
    showPassword: 'Show password',
    hidePassword: 'Hide password',
    signIn: 'Sign in',
    signingIn: 'Signing in…',
    totpTitle: 'Two-factor verification',
    totpSubtitle: 'Enter the 6-digit code from your authenticator app or a one-time recovery code.',
    totpCode: 'Verification or recovery code',
    totpPlaceholder: '6-digit code or recovery code',
    verify: 'Verify and sign in',
    verifying: 'Verifying…',
    back: 'Back to sign in',
    uninitializedTitle: 'Credentials not initialized (fail-closed)',
    uninitializedBody: 'No user account has been configured yet. All logins and protected routes remain blocked until an account is created from the host terminal.',
    uninitializedCmd: 'dsh auth set-user <username>',
    copyCmd: 'Copy',
    copiedCmd: 'Copied',
    invalidCredentials: 'Invalid username or password.',
    invalidTotp: 'Invalid or expired verification code.',
    challengeExpired: 'Verification challenge expired. Sign in again.',
    rateLimited: 'Too many failed attempts. Try again later.',
    rateLimitedSeconds: 'Too many failed attempts. Try again in {seconds} seconds.',
    authBusy: 'Authentication service is busy. Try again shortly.',
    networkError: 'Request failed. Check that the server is reachable and try again.',
    langSwitch: '中文',
  },
} as const

/**
 * Render the standalone login page with a cryptographic per-response CSP nonce.
 * @param options - Initialization state and preferred language facts.
 * @returns HTML document and matching strict Content-Security-Policy header value.
 */
export function renderLoginPage(options: LoginPageOptions): RenderedLoginPage {
  const nonce = randomBytes(16).toString('base64')
  const lang = preferChinese(options.acceptLanguage) ? 'zh' : 'en'
  const t = LOGIN_COPY[lang]
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    'img-src data:',
    "connect-src 'self'",
    "form-action 'self'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
  ].join('; ')

  const clientBootstrap = escapeJsonForScript({
    lang,
    initialized: options.initialized,
    copy: LOGIN_COPY,
  })

  const html = `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(t.title)}</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%234d6bfe' stroke-width='2'%3E%3Cpath d='M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z'/%3E%3C/svg%3E">
<style nonce="${nonce}">
:root{color-scheme:light dark;--bg:#f5f6f8;--card:#ffffff;--border:rgba(15,23,42,.12);--text:#0f172a;--muted:#64748b;--input-bg:#ffffff;--accent:#2563eb;--accent-hover:#1d4ed8;--danger:#dc2626;--danger-bg:rgba(220,38,38,.08);--danger-border:rgba(220,38,38,.2);--warn:#92400e;--warn-bg:rgba(245,158,11,.10);--warn-border:rgba(245,158,11,.28);--code-bg:#f8fafc}
@media(prefers-color-scheme:dark){:root{--bg:#111216;--card:#1a1c22;--border:rgba(255,255,255,.12);--text:#f8fafc;--muted:#9ca3af;--input-bg:#13151a;--accent:#4d6bfe;--accent-hover:#3b5bfd;--danger:#f87171;--danger-bg:rgba(248,113,113,.12);--danger-border:rgba(248,113,113,.25);--warn:#fbbf24;--warn-bg:rgba(251,191,36,.10);--warn-border:rgba(251,191,36,.28);--code-bg:#12141a}}
*{box-sizing:border-box}
body{margin:0;min-height:100dvh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Hiragino Sans GB','Microsoft YaHei',sans-serif;-webkit-font-smoothing:antialiased}
.card{width:100%;max-width:412px;background:var(--card);border:1px solid var(--border);border-radius:16px;padding:28px;box-shadow:0 12px 36px rgba(15,23,42,.08)}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px}
.brand{display:flex;align-items:center;gap:10px;font-weight:500;font-size:14px}
.badge{width:28px;height:28px;border-radius:8px;display:grid;place-items:center;background:rgba(77,107,254,.12);color:var(--accent)}
.lang-btn{border:1px solid var(--border);background:transparent;color:var(--muted);border-radius:8px;padding:4px 10px;font-size:12px;cursor:pointer;transition:color .15s,border-color .15s}
.lang-btn:hover{color:var(--text)}
h1{margin:0 0 6px;font-size:20px;line-height:28px;font-weight:500;letter-spacing:-.01em}
.sub{margin:0 0 20px;font-size:13px;line-height:20px;color:var(--muted)}
form{display:flex;flex-direction:column;gap:14px}
.field{display:flex;flex-direction:column;gap:6px}
label{font-size:13px;line-height:18px;font-weight:500;color:var(--text)}
.input-wrap{position:relative;display:flex;align-items:center}
input{width:100%;height:40px;padding:0 12px;border-radius:10px;border:1px solid var(--border);background:var(--input-bg);color:var(--text);font-size:14px;outline:none;transition:border-color .15s,box-shadow .15s}
.input-wrap input{padding-right:40px}
input::placeholder{color:var(--muted);opacity:.72}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(77,107,254,.18)}
.eye-btn{position:absolute;right:6px;width:28px;height:28px;border:none;border-radius:6px;background:transparent;color:var(--muted);display:grid;place-items:center;cursor:pointer;padding:0}
.eye-btn:hover{color:var(--text)}
.btn{height:40px;margin-top:4px;border:none;border-radius:10px;background:var(--accent);color:#fff;font-size:14px;font-weight:500;cursor:pointer;transition:background .15s,opacity .15s}
.btn:hover:not(:disabled){background:var(--accent-hover)}
.btn:disabled{opacity:.6;cursor:not-allowed}
.btn-secondary{height:38px;border:1px solid var(--border);border-radius:10px;background:transparent;color:var(--muted);font-size:13px;font-weight:500;cursor:pointer}
.btn-secondary:hover{color:var(--text)}
.alert{border-radius:10px;padding:10px 12px;font-size:13px;line-height:19px;margin-bottom:16px}
.alert-error{background:var(--danger-bg);border:1px solid var(--danger-border);color:var(--danger)}
.uninit-cmd{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 12px;border-radius:10px;background:var(--warn-bg);border:1px solid var(--warn-border)}
.cmd{margin:0;color:var(--text);font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12.5px;line-height:18px;word-break:break-all}
.copy-btn{flex:none;border:1px solid var(--border);background:var(--card);color:var(--text);border-radius:7px;padding:4px 10px;font-size:12px;font-weight:500;cursor:pointer}
.copy-btn:hover{border-color:var(--accent);color:var(--accent)}
[hidden]{display:none!important}
</style>
</head>
<body>
<main class="card">
  <div class="top">
    <div class="brand">
      <span class="badge" aria-hidden="true">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z"/></svg>
      </span>
      <span>DeepSeek Harness</span>
    </div>
    <button type="button" id="lang-toggle" class="lang-btn">${escapeHtml(t.langSwitch)}</button>
  </div>
  <h1 id="heading">${escapeHtml(options.initialized ? t.title : t.uninitializedTitle)}</h1>
  <p id="subtitle" class="sub">${escapeHtml(options.initialized ? t.subtitle : t.uninitializedBody)}</p>
  <div id="uninit-box" class="uninit-cmd" ${options.initialized ? 'hidden' : ''}>
    <code id="uninit-cmd-text" class="cmd">${escapeHtml(t.uninitializedCmd)}</code>
    <button type="button" id="copy-cmd" class="copy-btn">${escapeHtml(t.copyCmd)}</button>
  </div>
  <div id="error-box" class="alert alert-error" role="alert" hidden></div>
  <form id="login-form" autocomplete="on" ${options.initialized ? '' : 'hidden'}>
    <div class="field">
      <label id="label-username" for="username">${escapeHtml(t.username)}</label>
      <input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" placeholder="${escapeHtml(t.usernamePlaceholder)}" required autofocus>
    </div>
    <div class="field">
      <label id="label-password" for="password">${escapeHtml(t.password)}</label>
      <div class="input-wrap">
        <input id="password" name="password" type="password" autocomplete="current-password" placeholder="${escapeHtml(t.passwordPlaceholder)}" required>
        <button type="button" id="toggle-password" class="eye-btn" aria-label="${escapeHtml(t.showPassword)}" aria-pressed="false">
          <svg id="eye-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
        </button>
      </div>
    </div>
    <button id="login-submit" class="btn" type="submit">${escapeHtml(t.signIn)}</button>
  </form>
  <form id="totp-form" autocomplete="one-time-code" hidden>
    <div class="field">
      <label id="label-totp" for="totp-code">${escapeHtml(t.totpCode)}</label>
      <input id="totp-code" name="code" type="text" inputmode="text" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" placeholder="${escapeHtml(t.totpPlaceholder)}" required>
    </div>
    <button id="totp-submit" class="btn" type="submit">${escapeHtml(t.verify)}</button>
    <button id="totp-back" class="btn-secondary" type="button">${escapeHtml(t.back)}</button>
  </form>
</main>
<script nonce="${nonce}">
(function(){
  const state = ${clientBootstrap};
  let lang = state.lang;
  let challengeToken = '';
  let step = 'password';
  let activeError = null;
  const el = (id) => document.getElementById(id);
  const heading = el('heading');
  const subtitle = el('subtitle');
  const errorBox = el('error-box');
  const loginForm = el('login-form');
  const totpForm = el('totp-form');
  const langToggle = el('lang-toggle');
  const loginSubmit = el('login-submit');
  const totpSubmit = el('totp-submit');
  const totpBack = el('totp-back');
  const passwordInput = el('password');
  const togglePassword = el('toggle-password');
  const copyCmdBtn = el('copy-cmd');

  function formatError(err){
    if(!err) return '';
    const c = state.copy[lang];
    if(err.code === 'RATE_LIMITED'){
      if(typeof err.retryAfterSeconds === 'number' && err.retryAfterSeconds > 0){
        return c.rateLimitedSeconds.replace('{seconds}', String(err.retryAfterSeconds));
      }
      return c.rateLimited;
    }
    if(err.code === 'AUTH_NOT_INITIALIZED') return c.uninitializedTitle;
    if(err.code === 'AUTH_BUSY') return c.authBusy;
    if(err.code === 'CHALLENGE_INVALID') return c.challengeExpired;
    if(err.code === 'INVALID_TOTP') return c.invalidTotp;
    if(err.code === 'INVALID_CREDENTIALS') return c.invalidCredentials;
    if(err.code === 'NETWORK_ERROR') return c.networkError;
    return err.fallback || c.invalidCredentials;
  }

  function showError(err){
    activeError = err;
    const msg = formatError(err);
    if(!msg){errorBox.hidden=true;errorBox.textContent='';return;}
    errorBox.textContent=msg;
    errorBox.hidden=false;
  }

  function applyCopy(){
    const c = state.copy[lang];
    document.documentElement.lang = lang;
    document.title = c.title;
    langToggle.textContent = c.langSwitch;
    el('label-username').textContent = c.username;
    el('username').placeholder = c.usernamePlaceholder;
    el('label-password').textContent = c.password;
    passwordInput.placeholder = c.passwordPlaceholder;
    togglePassword.setAttribute('aria-label', passwordInput.type === 'text' ? c.hidePassword : c.showPassword);
    el('label-totp').textContent = c.totpCode;
    el('totp-code').placeholder = c.totpPlaceholder;
    totpBack.textContent = c.back;
    if(copyCmdBtn) copyCmdBtn.textContent = c.copyCmd;
    if(activeError) showError(activeError);
    if(!state.initialized){
      heading.textContent = c.uninitializedTitle;
      subtitle.textContent = c.uninitializedBody;
      return;
    }
    if(step === 'totp'){
      heading.textContent = c.totpTitle;
      subtitle.textContent = c.totpSubtitle;
      totpSubmit.textContent = c.verify;
    } else {
      heading.textContent = c.title;
      subtitle.textContent = c.subtitle;
      loginSubmit.textContent = c.signIn;
    }
  }

  langToggle.addEventListener('click', function(){
    lang = lang === 'zh' ? 'en' : 'zh';
    applyCopy();
  });

  if(copyCmdBtn){
    copyCmdBtn.addEventListener('click', function(){
      const cmdText = el('uninit-cmd-text').textContent || '';
      if(navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(cmdText).then(function(){
          copyCmdBtn.textContent = state.copy[lang].copiedCmd;
          setTimeout(function(){ copyCmdBtn.textContent = state.copy[lang].copyCmd; }, 1600);
        }).catch(function(){});
      }
    });
  }

  togglePassword.addEventListener('click', function(){
    const visible = passwordInput.type === 'text';
    passwordInput.type = visible ? 'password' : 'text';
    togglePassword.setAttribute('aria-pressed', visible ? 'false' : 'true');
    togglePassword.setAttribute('aria-label', visible ? state.copy[lang].showPassword : state.copy[lang].hidePassword);
  });

  for(const id of ['username','password','totp-code']){
    el(id).addEventListener('input', function(){ if(activeError) showError(null); });
  }

  totpBack.addEventListener('click', function(){
    challengeToken = '';
    step = 'password';
    totpForm.hidden = true;
    loginForm.hidden = false;
    el('totp-code').value = '';
    passwordInput.value = '';
    showError(null);
    applyCopy();
    passwordInput.focus();
  });

  loginForm.addEventListener('submit', async function(ev){
    ev.preventDefault();
    const c = state.copy[lang];
    showError(null);
    loginSubmit.disabled = true;
    loginSubmit.textContent = c.signingIn;
    try{
      const res = await fetch('/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({
          username: el('username').value,
          password: passwordInput.value
        })
      });
      const data = await res.json().catch(function(){return {};});
      if(res.ok && data.status === 'authenticated'){
        window.location.replace('/');
        return;
      }
      if(res.ok && data.status === 'totp_required' && typeof data.challengeToken === 'string'){
        challengeToken = data.challengeToken;
        step = 'totp';
        loginForm.hidden = true;
        totpForm.hidden = false;
        applyCopy();
        el('totp-code').focus();
        return;
      }
      if(res.status === 429){
        showError({ code: 'RATE_LIMITED', retryAfterSeconds: data.retryAfterSeconds });
      } else if(res.status === 503){
        showError({ code: data.code === 'AUTH_BUSY' ? 'AUTH_BUSY' : 'AUTH_NOT_INITIALIZED' });
      } else {
        showError({ code: data.code || 'INVALID_CREDENTIALS', fallback: c.invalidCredentials });
      }
    }catch(_err){
      showError({ code: 'NETWORK_ERROR' });
    }finally{
      loginSubmit.disabled = false;
      loginSubmit.textContent = state.copy[lang].signIn;
    }
  });

  totpForm.addEventListener('submit', async function(ev){
    ev.preventDefault();
    const c = state.copy[lang];
    showError(null);
    totpSubmit.disabled = true;
    totpSubmit.textContent = c.verifying;
    try{
      const res = await fetch('/auth/login/totp', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({
          challengeToken: challengeToken,
          code: el('totp-code').value
        })
      });
      const data = await res.json().catch(function(){return {};});
      if(res.ok && data.status === 'authenticated'){
        window.location.replace('/');
        return;
      }
      if(data.code === 'CHALLENGE_INVALID'){
        challengeToken = '';
        step = 'password';
        totpForm.hidden = true;
        loginForm.hidden = false;
        applyCopy();
      }
      showError({
        code: res.status === 429 ? 'RATE_LIMITED' : (data.code || 'INVALID_TOTP'),
        retryAfterSeconds: data.retryAfterSeconds,
        fallback: c.invalidTotp
      });
    }catch(_err){
      showError({ code: 'NETWORK_ERROR' });
    }finally{
      totpSubmit.disabled = false;
      totpSubmit.textContent = state.copy[lang].verify;
    }
  });
})();
</script>
</body>
</html>
`

  return { html, csp }
}
