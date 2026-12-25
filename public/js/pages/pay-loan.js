import { $, api, inr, loadMe, onSubmit } from '../common.js';
const { active } = await loadMe(), form = $('loanPayForm');
async function hint() {
  const { loans } = await api('dues');
  $('loanId').placeholder = loans.map(l => `${l.loan_id}: EMI ${inr(l.emi_amount)}, ${inr(l.outstanding)} left`).join(' | ') || 'No active loans';
}
hint();
onSubmit(form, $('loanPayMsg'), async () => {
  const loan = $('loanId').value.trim().toUpperCase(), amount = Number($('emiAmt').value);
  await api('loans/pay', { from: active.account_id, loan, amount });
  form.reset();
  await hint();
  return `✅ EMI of ${inr(amount)} paid successfully for Loan ID: ${loan}`;
});
