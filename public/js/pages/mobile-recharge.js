import { $, api, loadMe, onSubmit } from '../common.js';
const { active } = await loadMe(), form = $('rechForm');
onSubmit(form, $('rMsg'), async () => {
  const service = $('service').value, number = $('number').value.trim();
  await api('bills', { from: active.account_id, service, number, amount: Number($('rechAmt').value) });
  form.reset();
  return `Recharge successful for ${service} number ${number}!`;
});
