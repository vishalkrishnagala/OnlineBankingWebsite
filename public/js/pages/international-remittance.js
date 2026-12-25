import { $, api, inr, loadMe, onSubmit } from '../common.js';
const { active } = await loadMe(), form = $('remitForm');
onSubmit(form, $('res'), async () => {
  const amount = Number($('inr').value), currency = $('country').value;
  const { received } = await api('transfers/international', { from: active.account_id, name: $('rName').value.trim(), account: $('rAccount').value, currency, amount });
  form.reset();
  return `${inr(amount)} sent successfully. Recipient will receive ≈ ${received} ${currency}.`;
});
