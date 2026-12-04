// Development-only cross-check of the BBS shapes draft-irtf-cfrg-bbs-signatures-10 has no
// fixture for — a signature over zero messages, and a proof that discloses no message — against
// a second implementation (@digitalbazaar/bbs-signatures, pinned by package-lock.json).
//
//   node cross-check.mjs check [--no-dotnet]   qualify the second implementation against the
//                                              draft's published bytes, check the committed
//                                              vector file, and (unless --no-dotnet) verify what
//                                              NetCrypto signs and derives right now
//   node cross-check.mjs generate              rewrite the vector file
//
// Nothing in NetCrypto.sln, the build workflow, the test suite or the NuGet package runs this or
// needs Node. See README.md next to this file.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import * as bbs from '@digitalbazaar/bbs-signatures';

const here = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = join(here, '..', '..');
const vectorFile = join(
  repositoryRoot, 'tests', 'NetCrypto.Tests', 'Crypto', 'Vectors', 'bbs-empty-shapes.json');
const ciphersuite = bbs.CIPHERSUITES.BLS12381_SHA256;

const fromHex = text => Uint8Array.from(Buffer.from(text, 'hex'));
const toHex = bytes => Buffer.from(bytes).toString('hex');

// Published draft-10 BLS12-381-SHA-256 bytes, shared with the public API tests.
const draft = JSON.parse(readFileSync(
  join(dirname(vectorFile), 'bbs-draft10-sha256.json'), 'utf8'));

// The shapes pinned in the vector file. Every proof discloses nothing.
const shapes = [
  {name: 'zero messages, header, presentation header', messageCount: 0, header: true, presentationHeader: true},
  {name: 'zero messages, no header, no presentation header', messageCount: 0, header: false, presentationHeader: false},
  {name: 'one message, nothing revealed', messageCount: 1, header: true, presentationHeader: true},
  {name: 'ten messages, nothing revealed', messageCount: 10, header: true, presentationHeader: true}
];

// ---------------------------------------------------------------------------------------------
// The second implementation, with every failure mode turned into "false"
// ---------------------------------------------------------------------------------------------
const sign = ({secretKey, publicKey, header, messages}) =>
  bbs.sign({secretKey, publicKey, header, messages, ciphersuite});

async function verifySignature({publicKey, signature, header, messages}) {
  try {
    return await bbs.verifySignature({publicKey, signature, header, messages, ciphersuite}) === true;
  } catch {
    return false;
  }
}

const deriveProof = ({publicKey, signature, header, messages, presentationHeader, disclosedMessageIndexes}) =>
  bbs.deriveProof({
    publicKey, signature, header, messages, presentationHeader, disclosedMessageIndexes, ciphersuite
  });

async function verifyProof({
  publicKey, proof, header, presentationHeader, disclosedMessages = [], disclosedMessageIndexes = []
}) {
  try {
    return await bbs.verifyProof({
      publicKey, proof, header, presentationHeader, disclosedMessages, disclosedMessageIndexes, ciphersuite
    }) === true;
  } catch {
    return false;
  }
}

function flipLastByte(bytes) {
  const copy = Uint8Array.from(bytes);
  copy[copy.length - 1] ^= 0x01;
  return copy;
}

// Rejections every proof that discloses nothing must get from the second implementation.
async function assertProofRevealingNothing({publicKey, proof, header, presentationHeader, messageCount, what}) {
  assert.equal(proof.length, 272 + 32 * messageCount,
    `${what}: a proof revealing nothing over ${messageCount} message(s) is 272 + 32 x ${messageCount} bytes`);
  assert.equal(await verifyProof({publicKey, proof, header, presentationHeader}), true,
    `${what}: the second implementation must verify the proof`);
  assert.equal(await verifyProof({publicKey, proof: flipLastByte(proof), header, presentationHeader}), false,
    `${what}: an altered proof must be rejected`);
  assert.equal(
    await verifyProof({publicKey, proof, header, presentationHeader: Uint8Array.from([...presentationHeader, 1])}),
    false, `${what}: another presentation header must be rejected`);
  assert.equal(
    await verifyProof({publicKey, proof, header: Uint8Array.from([...header, 1]), presentationHeader}),
    false, `${what}: another header must be rejected`);
  assert.equal(
    await verifyProof({
      publicKey, proof, header, presentationHeader,
      disclosedMessages: [fromHex(draft.messages[0])], disclosedMessageIndexes: [0]
    }),
    false, `${what}: a claimed disclosed message must be rejected`);
}

// ---------------------------------------------------------------------------------------------
// Installed versions, and the lockfile they must match
// ---------------------------------------------------------------------------------------------
function installedVersions() {
  const lock = JSON.parse(readFileSync(join(here, 'package-lock.json'), 'utf8'));
  const versions = {};
  for(const name of ['@digitalbazaar/bbs-signatures', '@noble/curves', '@noble/hashes']) {
    const installed = JSON.parse(
      readFileSync(join(here, 'node_modules', ...name.split('/'), 'package.json'), 'utf8')).version;
    const locked = lock.packages[`node_modules/${name}`]?.version;
    assert.equal(installed, locked,
      `${name}: installed ${installed} but package-lock.json pins ${locked}; run "npm ci --ignore-scripts"`);
    versions[name] = installed;
  }
  return versions;
}

// ---------------------------------------------------------------------------------------------
// 1. Qualification: the second implementation reproduces the draft's published bytes
// ---------------------------------------------------------------------------------------------
async function qualify() {
  const secretKey = fromHex(draft.secretKey);
  const publicKey = fromHex(draft.publicKey);
  const header = fromHex(draft.header);
  const presentationHeader = fromHex(draft.presentationHeader);
  const messages = draft.messages.map(fromHex);

  assert.equal(toHex(await bbs.secretKeyToPublicKey({secretKey, ciphersuite})), draft.publicKey,
    '8.4.1: public key derived from the secret key');
  for(const section of ['8.4.4.1', '8.4.4.2']) {
    const fixture = draft.signatures[section];
    const signed = messages.slice(0, fixture.messageCount);
    assert.equal(toHex(await sign({secretKey, publicKey, header, messages: signed})),
      fixture.signature, `${section}: published signature bytes`);
  }
  for(const section of ['8.4.5.1', '8.4.5.2', '8.4.5.3']) {
    const fixture = draft.proofs[section];
    const signed = messages.slice(0, fixture.messageCount);
    assert.equal(
      await verifyProof({
        publicKey, proof: fromHex(fixture.proof), header, presentationHeader,
        disclosedMessages: fixture.disclosedIndexes.map(index => signed[index]),
        disclosedMessageIndexes: fixture.disclosedIndexes
      }),
      true, `${section}: published proof verifies`);
  }
  console.log('qualification: the second implementation reproduces draft-10 8.4.1, 8.4.4.1 and ' +
    '8.4.4.2 and verifies the published proofs of 8.4.5.1, 8.4.5.2 and 8.4.5.3');
}

// ---------------------------------------------------------------------------------------------
// 2. The vector file
// ---------------------------------------------------------------------------------------------
function inputsOf(shape) {
  return {
    messages: draft.messages.slice(0, shape.messageCount),
    header: shape.header ? draft.header : '',
    presentationHeader: shape.presentationHeader ? draft.presentationHeader : ''
  };
}

async function generate() {
  await qualify();
  const versions = installedVersions();
  const secretKey = fromHex(draft.secretKey);
  const publicKey = fromHex(draft.publicKey);
  const cases = [];
  for(const shape of shapes) {
    const inputs = inputsOf(shape);
    const header = fromHex(inputs.header);
    const presentationHeader = fromHex(inputs.presentationHeader);
    const messages = inputs.messages.map(fromHex);
    const signature = await sign({secretKey, publicKey, header, messages});
    const proof = await deriveProof({
      publicKey, signature, header, messages, presentationHeader, disclosedMessageIndexes: []
    });
    await assertProofRevealingNothing({
      publicKey, proof, header, presentationHeader, messageCount: shape.messageCount, what: shape.name
    });
    cases.push({
      name: shape.name,
      messages: inputs.messages,
      header: inputs.header,
      presentationHeader: inputs.presentationHeader,
      signature: toHex(signature),
      proofRevealingNothing: toHex(proof)
    });
  }
  const document = {
    description:
      'BBS (BLS12-381-SHA-256) shapes that draft-irtf-cfrg-bbs-signatures-10 has no fixture for: a ' +
      'signature over zero messages, and proofs that disclose no message. Produced by a second ' +
      'implementation; these are not published IETF bytes. Signatures are deterministic. Proofs ' +
      'are randomized, so regenerating this file changes every proofRevealingNothing value.',
    provenance: {
      producedBy: 'tools/bbs-cross-check/cross-check.mjs',
      command: 'cd tools/bbs-cross-check && npm ci --ignore-scripts && npm run generate',
      implementation: '@digitalbazaar/bbs-signatures',
      versions,
      node: process.version,
      generatedOn: new Date().toISOString().slice(0, 10),
      ciphersuite,
      qualifiedAgainst:
        'draft-irtf-cfrg-bbs-signatures-10: reproduces 8.4.1 (public key), 8.4.4.1 and 8.4.4.2 ' +
        '(signature bytes); verifies the published proofs of 8.4.5.1, 8.4.5.2 and 8.4.5.3',
      inputs:
        'key pair of draft-10 8.4.1; messages are the first N of draft-10 8.2 (m_1..m_10); header ' +
        'and presentation header, where present, are the values of draft-10 8.4.4 and 8.4.5'
    },
    keyPair: {secretKey: draft.secretKey, publicKey: draft.publicKey},
    cases
  };
  writeFileSync(vectorFile, JSON.stringify(document, null, 2) + '\n');
  console.log(`wrote ${cases.length} cases to ${vectorFile}`);
}

async function checkVectorFile() {
  const versions = installedVersions();
  const document = JSON.parse(readFileSync(vectorFile, 'utf8'));
  assert.deepEqual(document.provenance.versions, versions,
    'the vector file was produced with other library versions than package-lock.json pins');
  assert.deepEqual(document.keyPair, {secretKey: draft.secretKey, publicKey: draft.publicKey});
  assert.equal(document.cases.length, shapes.length);
  const secretKey = fromHex(draft.secretKey);
  const publicKey = fromHex(draft.publicKey);
  for(const [index, shape] of shapes.entries()) {
    const pinned = document.cases[index];
    const inputs = inputsOf(shape);
    assert.equal(pinned.name, shape.name);
    assert.deepEqual(
      {messages: pinned.messages, header: pinned.header, presentationHeader: pinned.presentationHeader}, inputs,
      `${shape.name}: inputs`);
    const header = fromHex(inputs.header);
    const presentationHeader = fromHex(inputs.presentationHeader);
    const messages = inputs.messages.map(fromHex);
    assert.equal(toHex(await sign({secretKey, publicKey, header, messages})), pinned.signature,
      `${shape.name}: the pinned signature is what the second implementation signs`);
    assert.equal(
      await verifySignature({publicKey, signature: fromHex(pinned.signature), header, messages}), true,
      `${shape.name}: the pinned signature verifies`);
    await assertProofRevealingNothing({
      publicKey, proof: fromHex(pinned.proofRevealingNothing), header, presentationHeader,
      messageCount: shape.messageCount, what: `${shape.name} (pinned)`
    });
  }
  assert.equal(document.cases[2].signature, draft.signatures['8.4.4.1'].signature,
    'the one-message case is signed over the inputs of draft-10 8.4.4.1');
  assert.equal(document.cases[3].signature, draft.signatures['8.4.4.2'].signature,
    'the ten-message case is signed over the inputs of draft-10 8.4.4.2');
  console.log(`vector file: ${document.cases.length} pinned cases agree with the second implementation`);
}

// ---------------------------------------------------------------------------------------------
// 3. The reverse direction, live: what NetCrypto signs and derives right now
// ---------------------------------------------------------------------------------------------
async function checkNetCrypto() {
  const scratch = mkdtempSync(join(tmpdir(), 'netcrypto-bbs-cross-check-'));
  try {
    const output = join(scratch, 'public-artifacts.json');
    const run = spawnSync('dotnet', [
      'run', '--project', 'samples/NetCrypto.Samples.Bbs', '--configuration', 'Release',
      '--', '--interop-output', output
    ], {cwd: repositoryRoot, encoding: 'utf8'});
    assert.equal(run.status, 0, `the BBS sample failed:\n${run.stdout}\n${run.stderr}`);
    // A host without the native library must fail this check, not pass it with nothing checked.
    assert.equal(existsSync(output), true,
      'the BBS sample wrote no artifacts: the native BBS library is not available to it. Build it ' +
      '(cd native/zkryptium-ffi && cargo build --release) and rebuild the sample.');
    const artifacts = JSON.parse(readFileSync(output, 'utf8'));
    const publicKey = fromHex(artifacts.publicKey);
    assert.equal(artifacts.cases.length >= 3, true, 'the sample emits at least three shapes');
    const messageCounts = [];
    for(const made of artifacts.cases) {
      const header = fromHex(made.header);
      const presentationHeader = fromHex(made.presentationHeader);
      const messages = made.messages.map(fromHex);
      const signature = fromHex(made.signature);
      const what = `NetCrypto: ${made.name}`;
      assert.equal(await verifySignature({publicKey, signature, header, messages}), true,
        `${what}: the second implementation must verify the signature`);
      assert.equal(
        await verifySignature({publicKey, signature, header, messages: [...messages, new Uint8Array(0)]}), false,
        `${what}: the signature must not verify with one more (empty) message`);
      await assertProofRevealingNothing({
        publicKey, proof: fromHex(made.proofRevealingNothing), header, presentationHeader,
        messageCount: messages.length, what
      });
      messageCounts.push(messages.length);
    }
    assert.equal(messageCounts.includes(0), true, 'the sample emits a zero-message shape');
    assert.equal(messageCounts.some(count => count > 0), true, 'the sample emits a shape with messages');
    console.log(`NetCrypto: ${artifacts.cases.length} signatures and proofs revealing nothing, made just now ` +
      `(message counts ${messageCounts.join(', ')}), verify in the second implementation; alterations are rejected`);
  } finally {
    rmSync(scratch, {recursive: true, force: true});
  }
}

// Draft-10 requires ascending indices. Check the second implementation's behavior at both ends.
async function checkDisclosureOrder() {
  const publicKey = fromHex(draft.publicKey);
  const header = fromHex(draft.header);
  const presentationHeader = fromHex(draft.presentationHeader);
  const messages = draft.messages.slice(0, 4).map(fromHex);
  const signature = await sign({secretKey: fromHex(draft.secretKey), publicKey, header, messages});
  const derive = disclosedMessageIndexes => deriveProof({
    publicKey, signature, header, presentationHeader, messages, disclosedMessageIndexes
  });
  const verifies = (proof, disclosedMessageIndexes) => verifyProof({
    publicKey, proof, header, presentationHeader, disclosedMessageIndexes,
    disclosedMessages: disclosedMessageIndexes.map(index => messages[index])
  });

  for(const unsorted of [[2, 0], [3, 0, 1]]) {
    const ascending = unsorted.toSorted((left, right) => left - right);
    const proof = await derive(ascending);
    assert.equal(await verifies(proof, ascending), true, 'ascending indices round-trip');
    assert.equal(await verifies(proof, unsorted), false, 'a valid proof with unsorted indices is rejected');

    const proofFromUnsorted = await derive(unsorted);
    assert.equal(await verifies(proofFromUnsorted, unsorted), false, 'unsorted derivation does not round-trip');
    assert.equal(await verifies(proofFromUnsorted, ascending), false, 'sorting at verification does not repair the proof');
  }

  console.log('disclosure order: Digital Bazaar 3.1.0 rejects unsorted presentations and returns ' +
    'proofs for unsorted derivation inputs that fail verification in both orders');
}

// ---------------------------------------------------------------------------------------------
const [mode, ...flags] = process.argv.slice(2);
if(mode === 'generate' && flags.length === 0) {
  await generate();
} else if(mode === 'check' && flags.every(flag => flag === '--no-dotnet')) {
  await qualify();
  await checkVectorFile();
  await checkDisclosureOrder();
  if(flags.includes('--no-dotnet')) {
    console.log('skipped: the live NetCrypto direction (--no-dotnet)');
  } else {
    await checkNetCrypto();
  }
} else {
  console.error('usage: node cross-check.mjs check [--no-dotnet] | generate');
  process.exit(2);
}
