import { $, api, inr, loadMe, onSubmit } from '../common.js';
const me = await loadMe(), form = $('ccForm'), msg = $('ccMsg');
$('name').value = me.full_name;
$('email').value = me.email;
$('name').readOnly = $('email').readOnly = true;
if (!me.pan || !me.address) {
  form.style.display = 'none';
  msg.style.color = 'red';
  msg.innerHTML = '❌ PAN Card & Address are required to apply for a Credit Card.<br><br><a href="update-profile.html" class="btn btn-warning btn-sm">Update KYC Now</a>';
}
onSubmit(form, msg, async () => {
  const { card, fee } = await api('applications/card', { type: $('type').value, income: Number($('income').value) });
  $('income').value = '';
  return `✅ Approved! Card number ${card.replace(/(.{4})(?=.)/g, '$1 ')}. Note it down now, it is shown only once. Joining fee due: ${inr(fee)}.`;
});
