import { $, api, esc, inr } from '../common.js';
const COLOR = { Approved: 'text-success', Rejected: 'text-danger' };
$('appTable').innerHTML = (await api('applications')).map(a => `<tr><td>${esc(a.application_id.slice(0, 8))}...</td><td>${esc(a.type)}</td>
  <td>${inr(a.amount_requested)}</td><td class="${COLOR[a.status] ?? 'text-warning'} fw-bold">${esc(a.status)}</td>
  <td>${new Date(a.submitted_date).toLocaleDateString()}</td></tr>`).join('')
  || '<tr><td colspan="5" class="text-warning">No applications found.</td></tr>';
