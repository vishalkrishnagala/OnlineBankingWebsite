import { $, api, esc, loadMe, when } from '../common.js';
const { active } = await loadMe();
$('accountIdDisplay').textContent = `${active.account_type} ****${active.account_number.slice(-4)}`;
const { transactions } = await api(`accounts/${active.account_id}/transactions`);
$('noTransactions').style.display = transactions.length ? 'none' : 'block';
$('transactionsTableBody').innerHTML = transactions.map(t => `<tr><td>${when(t.transaction_date)}</td><td>${esc(t.type)}</td>
  <td>${esc(t.description)}</td><td class="${t.credit ? 'positive' : 'negative'}">${t.credit ? '+' : '-'}${Number(t.amount).toLocaleString('en-IN', { minimumFractionDigits: 2 })}</td></tr>`).join('');
