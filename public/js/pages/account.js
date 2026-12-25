import { $, api, esc, loadMe } from '../common.js';
const toggle = document.querySelector('.submenu-toggle'), submenu = document.querySelector('.submenu');
toggle.onclick = () => { submenu.style.display = toggle.classList.toggle('submenu-open') ? 'block' : 'none'; };

async function load() {
  const { accounts, active } = await loadMe();
  $('accountsTable').innerHTML = accounts.map(a => `<tr><td>${esc(a.account_type)}</td>` + (a === active
    ? `<td>${esc(a.account_number)}</td><td>₹ ${Number(a.balance).toLocaleString('en-IN')}</td><td><span class="active-badge">ACTIVE</span></td></tr>`
    : `<td>XXXX XXXX ${esc(a.account_number.slice(-4))}</td><td>₹ ****</td><td>${esc(a.status)}</td></tr>`)).join('');
}
const act = async (path, body, done) => {
  try { await api(path, body); alert(done); await load(); } catch (e) { alert(e.message); }
};
$('createAccountBtn').onclick = () => {
  const type = prompt('Enter Account Type (Savings / Current)')?.trim();
  if (type) act('accounts', { type: type[0].toUpperCase() + type.slice(1).toLowerCase() }, '✅ Account Created Successfully!');
};
$('deleteAccountBtn').onclick = () => {
  const account_number = prompt('Enter Account Number to Delete:')?.trim();
  if (account_number && confirm('Are you sure you want to delete this account?')) act('accounts/close', { account_number }, '✅ Account Deleted Successfully');
};
load();
