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

// ---------------------------------------------------------------------------------------------
// Published bytes: draft-irtf-cfrg-bbs-signatures-10, BLS12-381-SHA-256 (section 8.4), from
// https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-10.txt
// ---------------------------------------------------------------------------------------------
const draft = {
  // 8.4.1 Key Pair
  secretKey: '60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc',
  publicKey:
    'a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f285' +
    '1bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1' +
    'e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c',
  // 8.2 Messages (m_1 .. m_10; m_10 is the empty octet string)
  messages: [
    '9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02',
    'c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80',
    '7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73',
    '77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c',
    '496694774c5604ab1b2544eababcf0f53278ff50',
    '515ae153e22aae04ad16f759e07237b4',
    'd183ddc6e2665aa4e2f088af',
    'ac55fb33a75909ed',
    '96012096',
    ''
  ],
  header: '11223344556677889900aabbccddeeff',
  presentationHeader: 'bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501',
  // 8.4.4.1 Valid Single Message Signature (m_1)
  singleMessageSignature:
    '84773160b824e194073a57493dac1a20b667af70cd2352d8af241c77658da525' +
    '3aa8458317cca0eae615690d55b1f27164657dcafee1d5c1973947aa70e2cfbb' +
    '4c892340be5969920d0916067b4565a0',
  // 8.4.4.2 Valid Multi-Message Signature (m_1 .. m_10)
  multiMessageSignature:
    '8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e146' +
    '3e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed36' +
    '32078557b2ace7d44caed846e1a0a1e8',
  proofs: [
    {
      section: '8.4.5.1 Valid Single Message Proof',
      messageCount: 1, disclosedIndexes: [0],
      proof:
        '94916292a7a6bade28456c601d3af33fcf39278d6594b467e128a3f83686a104ef2b2fcf72df0215' +
        'eeaf69262ffe8194a19fab31a82ddbe06908985abc4c9825788b8a1610942d12b7f5debbea898529' +
        '6361206dbace7af0cc834c80f33e0aadaeea5597befbb651827b5eed5a66f1a959bb46cfd5ca1a81' +
        '7a14475960f69b32c54db7587b5ee3ab665fbd37b506830a49f21d592f5e634f47cee05a025a2f8f' +
        '94e73a6c15f02301d1178a92873b6e8634bafe4983c3e15a663d64080678dbf29417519b78af042b' +
        'e2b3e1c4d08b8d520ffab008cbaaca5671a15b22c239b38e940cfeaa5e72104576a9ec4a6fad78c5' +
        '32381aeaa6fb56409cef56ee5c140d455feeb04426193c57086c9b6d397d9418'
    },
    {
      section: '8.4.5.2 Valid Multi-Message, All Messages Disclosed Proof',
      messageCount: 10, disclosedIndexes: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
      proof:
        'b1f468aec2001c4f54cb56f707c6222a43e5803a25b2253e67b2210ab2ef9eab52db2d4b379935c4' +
        '823281eaf767fd37b08ce80dc65de8f9769d27099ae649ad4c9b4bd2cc23edcba52073a298087d24' +
        '95e6d57aaae051ef741adf1cbce65c64a73c8c97264177a76c4a03341956d2ae45ed3438ce598d5c' +
        'da4f1bf9507fecef47855480b7b30b5e4052c92a4360110c67327365763f5aa9fb85ddcbc2975449' +
        'b8c03db1216ca66b310f07d0ccf12ab460cdc6003b677fed36d0a23d0818a9d4d098d44f749e9100' +
        '8cf50e8567ef936704c8277b7710f41ab7e6e16408ab520edc290f9801349aee7b7b4e318e6a76e0' +
        '28e1dea911e2e7baec6a6a174da1a22362717fbae1cd961d7bf4adce1d31c2ab'
    },
    {
      section: '8.4.5.3 Valid Multi-Message, Some Messages Disclosed Proof',
      messageCount: 10, disclosedIndexes: [0, 2, 4, 6],
      proof:
        'a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3' +
        '011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b' +
        '063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c5999' +
        '6e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604' +
        'a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f7' +
        '2b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e45' +
        '3b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af931' +
        '6f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e' +
        '1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8' +
        'fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb7' +
        '3fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c' +
        '06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a'
    }
  ]
};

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
  assert.equal(toHex(await sign({secretKey, publicKey, header, messages: messages.slice(0, 1)})),
    draft.singleMessageSignature, '8.4.4.1: single-message signature bytes');
  assert.equal(toHex(await sign({secretKey, publicKey, header, messages})),
    draft.multiMessageSignature, '8.4.4.2: multi-message signature bytes');
  for(const fixture of draft.proofs) {
    const signed = messages.slice(0, fixture.messageCount);
    assert.equal(
      await verifyProof({
        publicKey, proof: fromHex(fixture.proof), header, presentationHeader,
        disclosedMessages: fixture.disclosedIndexes.map(index => signed[index]),
        disclosedMessageIndexes: fixture.disclosedIndexes
      }),
      true, `${fixture.section}: published proof verifies`);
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
  assert.equal(document.cases[2].signature, draft.singleMessageSignature,
    'the one-message case is signed over the inputs of draft-10 8.4.4.1');
  assert.equal(document.cases[3].signature, draft.multiMessageSignature,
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
