import { $, api, inr, loadMe, onSubmit } from '../common.js';
const me = await loadMe(), form = $('loanForm'), msg = $('loanMsg');
if (me.pan && me.address) form.style.display = 'block';
else {
  msg.style.color = 'red';
  msg.innerHTML = '❌ PAN Card & Address are required to apply for a Loan.<br><br><a href="update-profile.html" class="btn btn-warning btn-sm">Update KYC Now</a>';
}
onSubmit(form, msg, async () => {
  const type = $('loanType').value, amount = Number($('amount').value);
  const r = await api('applications/loan', { account: me.active.account_id, type, amount, years: Number($('tenure').value) });
  if (!r.approved) throw new Error(`Request rejected. Your loans cannot add up to more than ${inr(r.max)}.`);
  form.reset();
  return `✅ ${type} of ${inr(amount)} approved and credited! Loan ID: ${r.loanId}, EMI: ${inr(r.emi)}`;
});
