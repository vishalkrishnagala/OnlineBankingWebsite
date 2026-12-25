import { $, api, loadMe, onSubmit } from '../common.js';
const me = await loadMe();
$('bal').checked = me.balance_alerts;
$('txn').checked = me.transaction_alerts;
$('offer').checked = me.offers_alerts;
onSubmit($('alertForm'), $('alertMsg'), async () => {
  await api('preferences', { balance: $('bal').checked, transaction: $('txn').checked, offers: $('offer').checked });
  return 'Preferences saved successfully!';
});
