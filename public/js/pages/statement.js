import { $, api, esc, inr, loadMe, when } from '../common.js';
const me = await loadMe(), acc = me.active;
const { transactions } = await api(`accounts/${acc.account_id}/transactions`);
const all = transactions.reverse(); // oldest first
$('metaHolder').textContent = me.full_name;
$('metaAccount').textContent = acc.account_number;
$('metaType').textContent = acc.account_type;
$('metaDate').textContent = new Date().toLocaleString();

const month = offset => { const d = new Date(); return new Date(d.getFullYear(), d.getMonth() + offset, 1); };
const year = offset => new Date(new Date().getFullYear() + offset, 0, 1);
const PRESETS = { all: [], this_month: [month(0), month(1)], last_month: [month(-1), month(0)], this_year: [year(0), year(1)], last_year: [year(-1), year(0)] };
let range = [];

function render(label) {
  const [from = new Date(0), to = new Date(8.64e15)] = range;
  const rows = all.filter(t => new Date(t.transaction_date) >= from && new Date(t.transaction_date) < to);
  const before = all.filter(t => new Date(t.transaction_date) < from).at(-1);
  $('currentRangeDisplay').textContent = `Range: ${label}`;
  $('openingBalance').textContent = inr(before?.balance_after);
  $('closingBalance').textContent = inr((rows.at(-1) ?? before)?.balance_after);
  $('txBody').innerHTML = rows.map(t => `<tr><td style="white-space:nowrap;">${when(t.transaction_date)}</td><td>${esc(t.type)}</td><td>${esc(t.description)}</td>
    <td style="text-align:right; font-weight:600; color:${t.credit ? '#28a745' : '#ff6b6b'}">${t.credit ? '+' : '-'}${inr(t.amount)}</td></tr>`).join('')
    || '<tr><td colspan="4" class="text-warning text-center">No transactions match the selected range.</td></tr>';
}
const preset = $('presetRange'), from = $('fromDate'), to = $('toDate');
const usePreset = () => { from.value = to.value = ''; range = PRESETS[preset.value]; render(preset.selectedOptions[0].text); };
preset.onchange = usePreset;
$('resetFilter').onclick = () => { preset.value = 'all'; usePreset(); };
$('applyFilter').onclick = () => {
  if (!from.value && !to.value) return usePreset();
  const [y, m] = to.value.split('-').map(Number);
  range = [from.value ? new Date(`${from.value}-01T00:00`) : undefined, to.value ? new Date(y, m, 1) : undefined];
  preset.value = 'all';
  render(`${from.value || 'Start'} to ${to.value || 'Now'}`);
};
$('downloadPdfBtn').onclick = () => {
  const q = new URLSearchParams();
  if (range[0]) q.set('from', range[0].toISOString());
  if (range[1]) q.set('to', new Date(range[1] - 1).toISOString());
  location.href = `/api/accounts/${acc.account_id}/statement.pdf?${q}`;
};
$('printBtn').onclick = () => print();
$('closeBtn').onclick = () => { location.href = 'main.html'; };
usePreset();
