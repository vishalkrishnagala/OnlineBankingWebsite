import { $, api, esc, when } from '../common.js';
$('alertHistory').innerHTML = (await api('alerts')).map(a => `<div class="text-warning mb-1">⚠ ${esc(a.message)} <br>
  <span class="text-muted">${when(a.created_at)}</span></div>`).join('') || '<span style="color:white;">No alerts found.</span>';
