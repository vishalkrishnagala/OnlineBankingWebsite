import { $, api, inr, loadMe, say } from '../common.js';
const { active } = await loadMe(), btn = $('payAllBtn');
async function load() {
  const d = await api('dues');
  $('ccDue').textContent = inr(d.card);
  $('emiDue').textContent = inr(d.emi);
  $('totalDue').textContent = inr(d.total);
}
load();
btn.onclick = async () => {
  btn.disabled = true;
  try {
    await api('dues/pay-all', { from: active.account_id });
    say($('msg'), '✅ All dues paid successfully!', true);
    await load();
  } catch (e) { say($('msg'), e.message); }
  btn.disabled = false;
};
