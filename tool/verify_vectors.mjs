// Checks the signatures an integration test run printed, with Node's crypto instead of our own code.
// Usage: node tool/verify_vectors.mjs <log file>
import { readFileSync } from 'node:fs';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';

const lines = readFileSync(process.argv[2], 'utf8').split('\n').filter((line) => line.includes('VECTOR '));
if (lines.length === 0) throw new Error('The log holds no vectors');

let failed = false;
for (const line of lines) {
  const vector = JSON.parse(line.slice(line.indexOf('VECTOR ') + 7));
  const spki = Buffer.from(vector.publicKey, 'base64');
  let ok;
  if (vector.chain) {
    const chain = vector.chain.map((der) => new X509Certificate(Buffer.from(der, 'base64')));
    ok =
      chain[0].publicKey.export({ type: 'spki', format: 'der' }).equals(spki) &&
      chain.slice(0, -1).every((cert, i) => cert.verify(chain[i + 1].publicKey)) &&
      chain[0].raw.includes(Buffer.from(vector.challenge));
    console.log(`  ${chain.length} certificates, root: ${chain.at(-1).subject.replaceAll('\n', ', ')}`);
  } else {
    const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    const message = Buffer.from(vector.message, 'base64');
    const signature = Buffer.from(vector.signature, 'base64');
    ok = verify('sha256', message, key, signature) && !verify('sha256', Buffer.from('other'), key, signature);
  }
  console.log(`${ok ? 'ok    ' : 'FAILED'} ${vector.platform}`);
  failed ||= !ok;
}
process.exit(failed ? 1 : 0);
