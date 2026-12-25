import { $, api, loadMe, say } from '../common.js';
const range = $('limit'), show = () => { $('display').textContent = `₹${Number(range.value).toLocaleString('en-IN')}`; };
range.oninput = show;
range.value = Number((await loadMe()).transaction_limit);
show();
$('save').onclick = async () => {
  try {
    await api('limit', { limit: Number(range.value) });
    say($('msg'), `✅ New limit set to ${$('display').textContent}`, true);
  } catch (e) { say($('msg'), e.message); }
};
