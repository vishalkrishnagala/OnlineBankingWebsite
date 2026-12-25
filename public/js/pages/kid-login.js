import { $, api, say } from '../common.js';
let otpId;
$('getOtpBtn').addEventListener('click', async () => {
  try {
    ({ otpId } = await api('auth/kid', { email: $('childEmail').value }));
    $('otpBox').classList.remove('hidden');
    say($('msg'), 'If this child account exists, an OTP has been sent.', true);
  } catch (e) { say($('msg'), e.message); }
});
$('loginBtn').addEventListener('click', async () => {
  try {
    await api('auth/otp/verify', { otpId, otp: $('otpInput').value.trim() });
    location.href = 'Features/kiddy-spend.html';
  } catch (e) { say($('msg'), e.message); }
});
