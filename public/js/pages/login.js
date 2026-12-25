import { $, api, captcha, goToOtp, loadCaptcha } from '../common.js';
const code = $('loginCaptchaCode');
loadCaptcha(code);
document.querySelector('[data-captcha-reload]').onclick = () => loadCaptcha(code);

$('loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  for (const id of ['loginIdError', 'loginPassError', 'loginCaptchaError']) $(id).textContent = '';
  const btn = e.submitter;
  btn.disabled = true;
  try {
    goToOtp(await api('auth/login', { email: $('loginIdentifier').value, password: $('loginPassword').value, ...captcha($('loginCaptchaInput')) }), 'loginotp.html');
  } catch (err) {
    $(err.message.includes('CAPTCHA') ? 'loginCaptchaError' : 'loginPassError').textContent = err.message;
    $('loginCaptchaInput').value = '';
    loadCaptcha(code);
  }
  btn.disabled = false;
});
