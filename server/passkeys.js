import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse,
  verifyRegistrationResponse } from '@simplewebauthn/server';
import { query } from './db.js';

// The browser signs the real address of the page into every answer, so a look-alike site gets nothing it can use.
if (process.env.NODE_ENV === 'production' && !process.env.ORIGIN) throw new Error('ORIGIN is required in production, for example https://bank.example');
const origin = process.env.ORIGIN ?? `http://localhost:${process.env.PORT ?? 3000}`;
const rpID = new URL(origin).hostname;
const keysOf = userId => query('SELECT * FROM passkeys WHERE user_id=$1 ORDER BY created_at', [userId]);
const describe = keys => keys.map(k => ({ id: k.id, transports: k.transports }));

/** Options for the browser, or undefined when this customer has no passkey. */
export async function passkeyChallenge(userId) {
  const keys = await keysOf(userId);
  return keys.length ? generateAuthenticationOptions({ rpID, allowCredentials: describe(keys), userVerification: 'required' }) : undefined;
}
export async function verifyPasskey(userId, challenge, response) {
  const [k] = await query('SELECT * FROM passkeys WHERE id=$1 AND user_id=$2', [String(response?.id), userId]);
  if (!k) return false;
  try {
    const { verified, authenticationInfo } = await verifyAuthenticationResponse({ response, expectedChallenge: challenge, expectedOrigin: origin,
      expectedRPID: rpID, credential: { id: k.id, publicKey: new Uint8Array(Buffer.from(k.public_key, 'base64')), counter: Number(k.counter), transports: k.transports } });
    if (verified) await query('UPDATE passkeys SET counter=$2 WHERE id=$1', [k.id, authenticationInfo.newCounter]);
    return verified;
  } catch { return false; }
}

export async function newPasskeyOptions({ id, email, full_name }) {
  return generateRegistrationOptions({ rpName: 'Paylum Bank', rpID, userName: email, userDisplayName: full_name, userID: new TextEncoder().encode(id),
    excludeCredentials: describe(await keysOf(id)), authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' } });
}
const TRANSPORTS = ['ble', 'cable', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb'];
/** Returns the values to store, or null. */
export async function checkNewPasskey(challenge, response) {
  try {
    const { verified, registrationInfo } = await verifyRegistrationResponse({ response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID });
    if (!verified) return null;
    const { id, publicKey, counter, transports } = registrationInfo.credential;
    return { id, counter, publicKey: Buffer.from(publicKey).toString('base64'),
      transports: Array.isArray(transports) ? TRANSPORTS.filter(t => transports.includes(t)) : [] };
  } catch { return null; }
}
