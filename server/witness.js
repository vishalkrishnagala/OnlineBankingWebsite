import fs from 'node:fs';

// A second copy of the audit log, outside the database. Someone who deletes or rebuilds rows in the database
// cannot make them match this copy. Set AUDIT_URL to also send each entry to another system.
const { AUDIT_URL, AUDIT_TOKEN, AUDIT_DIR, DATA_DIR } = process.env;
const dir = AUDIT_DIR ?? DATA_DIR ?? 'data', file = `${dir}/audit-copy.jsonl`;
fs.mkdirSync(dir, { recursive: true });

// shortcut: every copied hash is held in memory, move to a lookup if the log reaches millions of rows
const copied = new Map();
const remember = e => copied.set(e.user_id, (copied.get(e.user_id) ?? new Set()).add(e.hash));
if (fs.existsSync(file)) for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
  try { remember(JSON.parse(line)); } catch { /* blank, or cut short by a crash */ }
}

export function copyAudit(entry) {
  const line = JSON.stringify(entry);
  fs.appendFileSync(file, `${line}\n`);
  remember(entry);
  if (AUDIT_URL) fetch(AUDIT_URL, { method: 'POST', body: line, signal: AbortSignal.timeout(10_000),
    headers: { 'Content-Type': 'application/json', ...(AUDIT_TOKEN && { Authorization: `Bearer ${AUDIT_TOKEN}` }) } })
    .then(r => { if (!r.ok) throw new Error(`status ${r.status}`); })
    .catch(e => console.error('Audit copy not delivered:', e.message));
}
export const copiedHashes = userId => copied.get(userId) ?? new Set();
