import { $, esc, inr, loadMe, setActive, when } from '../common.js';
const submenu = document.querySelector('.submenu'), toggle = document.querySelector('.submenu-toggle');
toggle.addEventListener('click', () => {
  submenu.style.display = submenu.classList.toggle('open') ? 'block' : 'none';
  toggle.classList.toggle('submenu-open');
});
const showAccount = () => $('account-section').scrollIntoView({ behavior: 'smooth' });
$('accountMenuBtn').addEventListener('click', e => { e.preventDefault(); $('sidebar').classList.remove('show'); showAccount(); });

async function load() {
  const me = await loadMe(), acc = me.active;
  $('userFullName').textContent = me.full_name;
  $('welcomeTitle').textContent = `Welcome, ${me.full_name}`;
  $('accountBalance').textContent = inr(acc.balance);
  $('mainAccountLabel').textContent = `Available Balance (${acc.account_type})`;
  $('accountNumber').textContent = acc.account_number;
  $('accountType').textContent = acc.account_type;
  $('lastLogin').textContent = me.previous_login ? when(me.previous_login) : 'First Time';
  $('accountStatus').textContent = me.frozen ? 'Frozen' : acc.status;
  $('switchAccountsRow').innerHTML = me.accounts.map(a => {
    const on = a === acc;
    return `<div class="col-md-3 col-sm-6"><div class="account-detail-card" style="${on ? 'border:2px solid #00e6e6' : ''}">
      <i class="bi ${on ? 'bi-check-circle-fill' : 'bi-wallet2'}"></i><h6>${esc(a.account_type)}</h6>
      <p>${inr(a.balance)}</p><p class="small">${esc(a.account_number)}</p>
      ${on ? '<span class="badge bg-info text-dark mt-2">Active</span>'
        : `<button class="btn btn-sm btn-outline-light switch-account-btn mt-2" data-id="${esc(a.account_id)}">Switch</button>`}
    </div></div>`;
  }).join('');
}
$('switchAccountsRow').addEventListener('click', async e => {
  if (!e.target.dataset.id) return;
  setActive(e.target.dataset.id);
  await load();
  showAccount();
});
$('viewTransBtn').onclick = () => { location.href = 'transactions.html'; };
$('downloadStmtBtn').onclick = () => { location.href = 'statement.html'; };
load();
