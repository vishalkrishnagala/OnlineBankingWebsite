import { $, api, inr, loadMe, onSubmit } from '../common.js';
const { active } = await loadMe(), form = $('ccPayForm');
async function hint() {
  const { cards } = await api('dues');
  $('ccNumber').placeholder = cards.map(c => `${c.card_type} ending ${c.last4}: ${inr(c.due)} due`).join(', ') || 'No card bills due';
}
hint();
onSubmit(form, $('ccMsg'), async () => {
  const amount = Number($('ccAmount').value);
  await api('cards/pay', { from: active.account_id, card: $('ccNumber').value.trim(), amount });
  form.reset();
  await hint();
  return `✅ ${inr(amount)} Credit Card bill paid successfully!`;
});
