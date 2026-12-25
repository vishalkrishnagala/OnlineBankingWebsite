import { $, api, esc, inr, loadMe, when } from '../common.js';
const row = $('childrenRow');
$('parentEmail').textContent = (await loadMe()).email;
async function load() {
  row.innerHTML = (await api('kiddy/wallets')).map(w => `<div class="col-md-6"><div class="child-card" data-id="${esc(w.wallet_id)}">
    <h5>👧 ${esc(w.child_name)}</h5><p>Email: ${esc(w.child_email)}</p><p>Phone: ${esc(w.child_phone)}</p>
    <p class="text-success">Balance: ${inr(w.balance)}</p><p class="text-info">Monthly Limit: ${inr(w.monthly_limit)}</p>
    <p class="text-warning">Spent This Month: ${inr(w.spent)}</p>
    <div class="input-group mt-2"><input class="form-control" type="number" placeholder="New Limit"><button class="btn btn-warning" data-act="limit">Update</button></div>
    <button class="btn btn-outline-info btn-sm mt-2" data-act="history">View Transactions</button><div class="mt-2 history"></div></div></div>`).join('')
    || "<p class='text-center text-warning'>No Kiddy accounts found.</p>";
}
row.onclick = async e => {
  const card = e.target.closest('.child-card'), act = e.target.dataset.act;
  if (!act) return;
  try {
    if (act === 'limit') {
      await api('kiddy/update', { wallet: card.dataset.id, limit: Number(card.querySelector('input').value) });
      alert('✅ Limit updated');
      return load();
    }
    const { history } = await api(`kiddy/wallet?wallet=${card.dataset.id}`);
    card.querySelector('.history').innerHTML = history.map(t => `<div class="border-bottom py-1">${inr(t.amount)} - ${esc(t.type)}<br><small>${when(t.txn_date)}</small></div>`).join('')
      || "<span style='color:white'>No transactions</span>";
  } catch (err) { alert(err.message); }
};
load();
