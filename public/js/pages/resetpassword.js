import { $, api, captcha, loadCaptcha } from '../common.js';
const code = $('captchaCode');
let otpId;
loadCaptcha(code);
document.querySelector('[data-captcha-reload]').onclick = () => loadCaptcha(code);

$('getOtpBtn').addEventListener('click', async () => {
  try {
    ({ otpId } = await api('auth/reset', { email: $('resetEmail').value, account: $('resetAccount').value, ...captcha($('captchaInput')) }));
    $('otpSection').classList.remove('hidden');
    alert('If these details match an account, an OTP has been sent to that email.');
  } catch (e) { alert(e.message); }
  $('captchaInput').value = '';
  $('captchaInput').required = false;
  loadCaptcha(code);
});
$('resetForm').addEventListener('submit', async e => {
  e.preventDefault();
  if (!otpId) return $('getOtpBtn').click();
  const password = $('newPassword').value;
  if (password !== $('confirmPassword').value) return alert('Passwords do not match.');
  try {
    await api('auth/reset/confirm', { otpId, otp: $('otpInput').value.trim(), password });
    alert('Password reset successful!');
    location.href = 'login.html';
  } catch (err) { alert(err.message); }
});
