import { $, api, esc, inr, when } from '../common.js';
const wallet = new URLSearchParams(location.search).get('wallet'); // only set when a parent opens it
if (!wallet) document.body.dataset.login = '/kid-login.html';
const AMOUNT = { Recharge: 'rechAmt', Utility: 'utilAmt', Games: 'gameAmt' };
async function load() {
  const w = await api(`kiddy/wallet${wallet ? `?wallet=${encodeURIComponent(wallet)}` : ''}`);
  $('balance').textContent = inr(w.balance);
  $('limitText').textContent = `Monthly Limit: ${inr(w.monthly_limit)} (spent ${inr(w.spent)})`;
  $('history').innerHTML = w.history.map(t => `<div class="border-bottom py-1">${inr(t.amount)} - ${esc(t.type)} <br><small>${when(t.txn_date)}</small></div>`).join('')
    || "<span style='color:white'>No transactions yet.</span>";
}
document.querySelectorAll('[data-spend]').forEach(btn => {
  btn.onclick = async () => {
    const input = $(AMOUNT[btn.dataset.spend]);
    btn.disabled = true;
    try {
      await api('kiddy/spend', { ...(wallet && { wallet }), type: btn.dataset.spend, amount: Number(input.value) });
      input.value = '';
      alert('✅ Payment Successful!');
      await load();
    } catch (e) { alert(e.message); }
    btn.disabled = false;
  };
});
load();
