import { $, api, inr, loadMe, onSubmit } from '../common.js';
const { active } = await loadMe(), form = $('extForm'), v = id => $(id).value.trim();
onSubmit(form, $('msg'), async () => {
  const name = v('name'), amount = Number(v('amount'));
  await api('transfers/external', { from: active.account_id, name, number: v('accNo'), bank: v('bankName'), ifsc: v('ifsc'), amount, via: v('transferType') });
  form.reset();
  return `${inr(amount)} sent successfully to ${name}!`;
});
