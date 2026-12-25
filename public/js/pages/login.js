import { $, api, captcha, goToOtp, loadCaptcha, usePasskey } from '../common.js';
const code = $('loginCaptchaCode');
loadCaptcha(code);
document.querySelector('[data-captcha-reload]').onclick = () => loadCaptcha(code);

$('loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  for (const id of ['loginIdError', 'loginPassError', 'loginCaptchaError']) $(id).textContent = '';
  const btn = e.submitter;
  btn.disabled = true;
  try {
    const next = await api('auth/login', { email: $('loginIdentifier').value, password: $('loginPassword').value, ...captcha($('loginCaptchaInput')) });
    if (next.passkey) {
      await api('auth/otp/verify', { otpId: next.otpId, otp: await usePasskey(next.passkey) });
      location.href = 'main.html';
    } else goToOtp(next, 'loginotp.html');
  } catch (err) {
    $(err.message.includes('CAPTCHA') ? 'loginCaptchaError' : 'loginPassError').textContent = err.message;
    $('loginCaptchaInput').value = '';
    loadCaptcha(code);
  }
  btn.disabled = false;
});
