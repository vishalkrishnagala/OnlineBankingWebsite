import { $, api, esc, inr, loadMe, onSubmit } from '../common.js';
const from = $('fromAccount'), to = $('toAccount'), amount = $('amount');
async function load() {
  const { accounts } = await loadMe();
  from.innerHTML = to.innerHTML = accounts.map(a => `<option value="${esc(a.account_id)}">${esc(a.account_type)} (****${esc(a.account_number.slice(-4))}) - ${inr(a.balance)}</option>`).join('');
  if (accounts[1]) to.selectedIndex = 1;
}
load();
onSubmit($('transferForm'), $('result'), async () => {
  const n = Number(amount.value);
  await api('transfers/internal', { from: from.value, to: to.value, amount: n });
  amount.value = '';
  await load();
  return `${inr(n)} transferred successfully!`;
});
