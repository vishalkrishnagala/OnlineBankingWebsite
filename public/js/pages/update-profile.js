import { $, api, loadMe, onSubmit } from '../common.js';
const me = await loadMe();
$('full_name').value = me.full_name;
$('email').value = me.email;
$('phone').value = me.phone;
$('address').value = me.address ?? '';
$('pancard').value = me.pan ?? '';
onSubmit($('profForm'), $('profMsg'), async () => {
  await api('profile', { full_name: $('full_name').value, phone: $('phone').value, address: $('address').value, pan: $('pancard').value.trim().toUpperCase() });
  $('pancard').value = (await loadMe()).pan ?? '';
  return '✅ Profile updated successfully!';
});
