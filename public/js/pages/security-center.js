import { $, api, esc, say, when } from '../common.js';
const browser = ua => `${/Edg/.exec(ua) ? 'Edge' : /Firefox/.exec(ua) ? 'Firefox' : /Chrome/.exec(ua) ? 'Chrome' : /Safari/.exec(ua) ? 'Safari' : 'Other browser'} on ${/Windows|Android|iPhone|Mac|Linux/.exec(ua)?.[0] ?? 'unknown device'}`;
let frozen;
async function load() {
  const s = await api('security');
  frozen = s.frozen;
  $('freezeText').textContent = frozen ? 'Your account is FROZEN. No money can leave it.' : 'Lost your phone or see a payment you did not make? Freeze stops all outgoing money at once.';
  $('freezeBtn').innerHTML = frozen ? '<i class="bi bi-unlock"></i> Unfreeze Account' : '<i class="bi bi-snow"></i> Freeze Account';
  $('devices').innerHTML = s.sessions.map(d => `<tr><td>${esc(browser(d.user_agent))}</td><td>${esc(d.ip)}</td><td>${when(d.last_seen)}</td>
    <td>${d.current ? '<span class="badge bg-info text-dark">This device</span>' : `<button class="btn btn-sm btn-warning" data-ref="${esc(d.ref)}">Sign out</button>`}</td></tr>`).join('');
  $('passkeys').innerHTML = s.passkeys.map((k, i) => `<tr><td>Passkey ${i + 1}</td><td>Added ${when(k.created_at)}</td>
    <td><button class="btn btn-sm btn-warning" data-passkey="${esc(k.id)}">Remove</button></td></tr>`).join('') || '<tr><td>No passkeys yet. Emailed OTPs are used.</td></tr>';
  $('integrity').textContent = s.intact ? '✅ Log integrity verified: no entry has been altered or deleted.' : '❌ Log integrity check FAILED: entries have been altered or deleted.';
  $('integrity').className = s.intact ? 'text-info' : 'text-danger fw-bold';
  $('activity').innerHTML = s.activity.map(a => `<tr><td>${when(a.at)}</td><td>${esc(a.event.replaceAll('_', ' '))}</td><td>${esc(a.detail)}</td><td>${esc(a.ip)}</td></tr>`).join('');
}
const act = async (path, body, done) => {
  try { await api(path, body); await load(); say($('msg'), done, true); } catch (e) { say($('msg'), e.message); }
};
$('freezeBtn').onclick = () => act('security/freeze', { frozen: !frozen }, frozen ? '✅ Account unfrozen.' : '✅ Account frozen.');
$('signoutAll').onclick = () => act('security/signout', { ref: 'others' }, '✅ All other devices signed out.');
$('passkeys').onclick = e => e.target.dataset.passkey && confirm('Remove this passkey?') && act('security/passkeys/remove', { id: e.target.dataset.passkey }, '✅ Passkey removed.');
$('addPasskey').onclick = async () => {
  try {
    if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON) throw new Error('This browser is too old for passkeys. Please update it.');
    const { options, passkeyId } = await api('security/passkeys/start', {});
    const credential = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })
      .catch(() => { throw new Error('No passkey was added.'); });
    await act('security/passkeys', { passkeyId, credential: credential.toJSON() }, '✅ Passkey added. It now replaces emailed OTPs.');
  } catch (e) { say($('msg'), e.message); }
};
$('devices').onclick = e => e.target.dataset.ref && act('security/signout', { ref: e.target.dataset.ref }, '✅ Device signed out.');
load();
