import { $, api, esc, inr, loadMe, onSubmit } from '../common.js';
const { active } = await loadMe(), form = $('kiddyForm'), list = $('kidsList');
async function load() {
  list.innerHTML = (await api('kiddy/wallets')).map(k => `<div class="border p-3 mb-3"><b>${esc(k.child_name)}</b> (${k.is_active ? '🟢 Active' : '🔴 Frozen'})<br>
    Balance ${inr(k.balance)}<br>Monthly Limit ${inr(k.monthly_limit)}
    <div class="mt-2 d-flex gap-2"><button class="btn btn-sm btn-info" data-href="kiddy-spend.html?wallet=${esc(k.wallet_id)}">Open</button>
    <button class="btn btn-sm btn-warning" data-wallet="${esc(k.wallet_id)}" data-active="${!k.is_active}">${k.is_active ? 'Freeze' : 'Unfreeze'}</button></div></div>`).join('')
    || "<span style='color:white'>No kids added</span>";
}
list.onclick = async e => {
  const { wallet, active: on } = e.target.dataset;
  if (!wallet) return;
  await api('kiddy/update', { wallet, active: on === 'true' }).catch(err => alert(err.message));
  load();
};
onSubmit(form, $('msg'), async () => {
  await api('kiddy/wallets', { from: active.account_id, name: $('childName').value.trim(), email: $('childEmail').value.trim(),
    phone: $('childPhone').value.trim(), amount: Number($('amount').value), limit: Number($('limit').value) });
  form.reset();
  await load();
  return '✅ Wallet Created & Funded';
});
load();
