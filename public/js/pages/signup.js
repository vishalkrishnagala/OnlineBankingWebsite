import { $, api, captcha, goToOtp, loadCaptcha } from '../common.js';
const code = $('signupCaptcha');
loadCaptcha(code);
document.querySelector('[data-captcha-reload]').onclick = () => loadCaptcha(code);
const v = id => $(id).value.trim();
const adult = new Date();
adult.setFullYear(adult.getFullYear() - 18);

$('signupForm').addEventListener('submit', async e => {
  e.preventDefault();
  document.querySelectorAll('.error-msg').forEach(el => { el.textContent = ''; });
  // Instant feedback only. The server repeats every one of these checks.
  const errors = Object.entries({
    'err-name': !/^[\p{L}][\p{L}\p{M} .'-]{1,59}$/u.test(v('name')) && 'Invalid name',
    'err-email': !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v('email')) && 'Invalid email',
    'err-phone': !/^[6-9]\d{9}$/.test(v('phone')) && 'Phone must be 10 digits',
    'err-dob': !v('dob') ? 'DOB required' : new Date(v('dob')) > adult && 'You must be 18+',
    'err-gender': !v('gender') && 'Gender required',
    'err-aadhaar': !/^[2-9]\d{11}$/.test(v('aadhaar')) && 'Aadhaar must be 12 digits and cannot start with 0 or 1',
    'err-type': !v('account_type') && 'Please select account type',
    'err-password': $('password').value.length < 10 && 'Password must be at least 10 characters',
    'err-confirm': $('password').value !== $('confirm_password').value && 'Passwords do not match',
    'err-captcha': !v('signupCaptchaInput') && 'Enter CAPTCHA',
  }).filter(([, message]) => message);
  errors.forEach(([id, message]) => { $(id).textContent = message; });
  if (errors.length) return $(errors[0][0]).scrollIntoView({ block: 'center' });

  e.submitter.disabled = true;
  try {
    goToOtp(await api('auth/signup', { full_name: v('name'), email: v('email'), phone: v('phone'), dob: v('dob'), gender: v('gender'),
      aadhaar: v('aadhaar'), account_type: v('account_type'), password: $('password').value, ...captcha($('signupCaptchaInput')) }), 'otp.html');
  } catch (err) {
    $(err.message.includes('CAPTCHA') ? 'err-captcha' : 'err-general').textContent = err.message;
    $('signupCaptchaInput').value = '';
    loadCaptcha(code);
  }
  e.submitter.disabled = false;
});
