export const $ = id => document.getElementById(id);
export const inr = n => new Intl.NumberFormat('en-IN', { style: 'currency', currency: 'INR' }).format(Number(n || 0));
export const when = d => new Date(d).toLocaleString();
/** Escape anything that goes into innerHTML. */
export const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const go = url => { location.href = url; };

/** Show the browser's passkey prompt and return the signed answer. */
export async function usePasskey(options) {
  if (!window.PublicKeyCredential?.parseRequestOptionsFromJSON) throw new Error('This browser is too old for passkeys. Please update it.');
  try {
    return (await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) })).toJSON();
  } catch { throw new Error('Passkey check cancelled. Nothing was changed.'); }
}

/** Call the server. If it asks for an OTP, collect one and repeat the same request with it. */
export async function api(path, body) {
  const res = await fetch(`/api/${path}`, body && {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Paylum': '1' }, body: JSON.stringify(body),
  });
  const data = await res.json();
  if (res.ok) return data;
  if (data.stepUp) {
    const otp = data.passkey ? await usePasskey(data.passkey)
      : prompt(`${data.error}\nEnter the 6-digit OTP sent to your email:`)?.trim();
    if (!otp) throw new Error('Cancelled. Nothing was changed.');
    return api(path, { ...body, otpId: data.stepUp, otp });
  }
  if (res.status === 401 && !path.startsWith('auth/')) {
    alert(data.error);
    go(document.body.dataset.login ?? '/login.html');
    return new Promise(() => {}); // the page is leaving
  }
  throw new Error(data.error);
}

export function say(el, text, ok = false) {
  el.style.color = ok ? '#00e6e6' : 'red';
  el.textContent = text;
}
/** Submit handler: blocks double clicks and shows errors in `msg`. The handler returns the success text. */
export function onSubmit(form, msg, handler) {
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = form.querySelector('button:not([type=button])');
    btn.disabled = true;
    msg.textContent = '';
    try {
      const text = await handler();
      if (text) say(msg, text, true);
    } catch (err) { say(msg, `❌ ${err.message}`); }
    btn.disabled = false;
  });
}

/* ---------- account the user is working with (the server still checks who owns it) ---------- */
export const setActive = id => localStorage.setItem('active_account', id);
export async function loadMe() {
  const me = await api('me');
  me.active = me.accounts.find(a => a.account_id === localStorage.getItem('active_account')) ?? me.accounts[0];
  return me;
}

/* ---------- CAPTCHA ---------- */
let captchaId;
export async function loadCaptcha(el) {
  try {
    const { id, svg } = await api('auth/captcha');
    captchaId = id;
    const img = new Image(170, 44);
    img.alt = 'CAPTCHA image';
    img.src = `data:image/svg+xml,${encodeURIComponent(svg)}`;
    el.replaceChildren(img);
  } catch { el.textContent = 'Reload'; }
}
export const captcha = input => ({ captchaId, captcha: input.value.trim() });

/* ---------- six-box OTP page (login and sign up) ---------- */
export function otpPage(onDone, start) {
  const otpId = sessionStorage.getItem('otp_id');
  if (!otpId) { alert('Unauthorized access! Please start again.'); go(start); return; }
  const boxes = [...document.querySelectorAll('.otp')], verify = $('verifyBtn'), timerEl = $('timerDisplay');
  let timer;
  const startTimer = seconds => {
    clearInterval(timer);
    verify.disabled = false;
    const end = Date.now() + seconds * 1000;
    const tick = () => {
      const left = Math.max(0, Math.round((end - Date.now()) / 1000));
      timerEl.textContent = left ? `⏳ Time Left: ${left}s` : '❌ OTP Expired';
      if (!left) { clearInterval(timer); verify.disabled = true; }
    };
    tick();
    timer = setInterval(tick, 1000);
  };
  startTimer(Number(sessionStorage.getItem('otp_seconds')));
  boxes[0].focus();
  boxes.forEach((box, i) => {
    box.setAttribute('aria-label', `Digit ${i + 1}`);
    box.addEventListener('input', () => {
      box.value = box.value.replace(/\D/g, '');
      if (box.value) boxes[i + 1]?.focus();
    });
    box.addEventListener('keydown', e => {
      if (e.key === 'Enter') verify.click();
      if (e.key === 'Backspace' && !box.value && i) { boxes[i - 1].value = ''; boxes[i - 1].focus(); }
    });
    box.addEventListener('paste', e => {
      e.preventDefault();
      [...e.clipboardData.getData('text').replace(/\D/g, '').slice(0, 6)].forEach((d, n) => { boxes[n].value = d; });
    });
  });
  verify.addEventListener('click', async () => {
    const otp = boxes.map(b => b.value).join('');
    if (otp.length !== 6) return alert('Enter all 6 digits');
    verify.disabled = true;
    try {
      const out = await api('auth/otp/verify', { otpId, otp });
      clearInterval(timer);
      sessionStorage.clear();
      onDone(out);
    } catch (e) { alert(e.message); verify.disabled = false; }
  });
  $('resendBtn').addEventListener('click', async () => {
    try {
      startTimer((await api('auth/otp/resend', { otpId })).seconds);
      boxes.forEach(b => { b.value = ''; });
      boxes[0].focus();
    } catch (e) { alert(e.message); }
  });
}
export function goToOtp({ otpId, seconds }, page) {
  sessionStorage.setItem('otp_id', otpId);
  sessionStorage.setItem('otp_seconds', seconds);
  go(page);
}

/* ---------- shared page behaviour ---------- */
const sidebar = $('sidebar'), menuBtn = $('menuBtn');
export async function logout() {
  await api('auth/logout', {}).catch(() => {});
  localStorage.clear();
  go(document.body.dataset.login ?? '/login.html');
}
document.addEventListener('click', e => {
  const t = e.target;
  if (sidebar && menuBtn.contains(t)) sidebar.classList.toggle('show');
  else if (sidebar && !sidebar.contains(t)) sidebar.classList.remove('show');
  if (t.closest('#logoutBtn')) logout();
  const link = t.closest('[data-href]');
  if (link) go(link.dataset.href);
  const eye = t.closest('[data-toggle-password]');
  if (eye) { const input = $(eye.dataset.togglePassword); input.type = input.type === 'password' ? 'text' : 'password'; }
});
if (sidebar) { // signed-in page: leave after 15 idle minutes (the server drops the session too)
  let idle;
  const reset = () => { clearTimeout(idle); idle = setTimeout(logout, 15 * 60_000); };
  for (const ev of ['click', 'keydown', 'scroll', 'touchstart']) addEventListener(ev, reset, { passive: true });
  reset();
}
