// Gets a short-lived Google access token for the service account.
// Uses only Web Crypto, fetch and TextEncoder, so it runs the same in Node and in a Cloudflare Worker.

const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const SHEETS_SCOPE = 'https://www.googleapis.com/auth/spreadsheets';

export type ServiceAccountKey = {
  client_email: string;
  private_key: string;
  private_key_id: string;
};

// Reads the key from the GOOGLE_SERVICE_ACCOUNT_KEY setting. Error messages never include the key itself.
export function parseServiceAccountKey(json: string | undefined): ServiceAccountKey {
  if (!json) {
    throw new Error('GOOGLE_SERVICE_ACCOUNT_KEY is not set');
  }
  let key: Partial<ServiceAccountKey>;
  try {
    key = JSON.parse(json);
  } catch {
    // JSON.parse's own error quotes part of the text, which here would be part of the private key.
    throw new Error('GOOGLE_SERVICE_ACCOUNT_KEY is not valid JSON');
  }
  if (
    typeof key.client_email !== 'string' ||
    typeof key.private_key !== 'string' ||
    typeof key.private_key_id !== 'string'
  ) {
    throw new Error('GOOGLE_SERVICE_ACCOUNT_KEY is missing client_email, private_key or private_key_id');
  }
  return { client_email: key.client_email, private_key: key.private_key, private_key_id: key.private_key_id };
}

// Trades a signed JWT for an access token that Google accepts for one hour.
export async function getAccessToken(key: ServiceAccountKey): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT', kid: key.private_key_id };
  const claims = {
    iss: key.client_email, // who is asking
    scope: SHEETS_SCOPE, // what access we want
    aud: TOKEN_URL, // who this JWT is meant for
    iat: now, // issued at
    exp: now + 3600, // expires in one hour, the most Google allows
  };

  const unsigned = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claims))}`;
  const jwt = `${unsigned}.${await sign(unsigned, key.private_key)}`;

  const response = await fetch(TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: jwt,
    }),
  });
  if (!response.ok) {
    throw new Error(`Google token request failed (${response.status}): ${await response.text()}`);
  }
  const data = (await response.json()) as { access_token: string };
  return data.access_token;
}

// Signs with RSA and SHA-256 ("RS256"), the only algorithm Google accepts for service account JWTs.
async function sign(text: string, privateKeyPem: string): Promise<string> {
  const cryptoKey = await crypto.subtle.importKey(
    'pkcs8',
    pemToBytes(privateKeyPem),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false, // can't be exported back out of Web Crypto
    ['sign'],
  );
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', cryptoKey, new TextEncoder().encode(text));
  return bytesToBase64url(new Uint8Array(signature));
}

// A PEM key is base64 text between BEGIN and END lines. Web Crypto wants the raw bytes inside.
function pemToBytes(pem: string): Uint8Array<ArrayBuffer> {
  const base64 = pem
    .replace('-----BEGIN PRIVATE KEY-----', '')
    .replace('-----END PRIVATE KEY-----', '')
    .replace(/\s/g, '');
  return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
}

function base64url(text: string): string {
  return bytesToBase64url(new TextEncoder().encode(text));
}

// JWTs use base64url: base64 with - and _ instead of + and /, and no = padding, so they're safe in URLs.
function bytesToBase64url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
