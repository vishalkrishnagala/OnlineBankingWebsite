import { $, otpPage } from '../common.js';
otpPage(({ accountNumber }) => {
  $('accNum').textContent = accountNumber;
  new bootstrap.Modal($('successModal')).show();
  $('goLogin').onclick = () => { location.href = 'login.html'; };
}, 'signup.html');
