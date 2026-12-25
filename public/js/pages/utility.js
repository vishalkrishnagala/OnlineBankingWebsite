import { $, api, inr, loadMe, onSubmit } from '../common.js';
const { active } = await loadMe(), form = $('billForm');
onSubmit(form, $('billMsg'), async () => {
  const service = $('serviceType').value, provider = $('provider').value.trim(), amount = Number($('billAmt').value);
  await api('bills', { from: active.account_id, service, provider, number: $('consumer').value.trim(), amount });
  form.reset();
  return `${inr(amount)} paid successfully to ${provider} (${service})`;
});
