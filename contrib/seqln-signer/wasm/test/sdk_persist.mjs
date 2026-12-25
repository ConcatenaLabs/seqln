// SDK channel-store persistence contract test.
//
// Proves that `SeqlnSigner`:
//   1. Awaits an async `channelStore.save(blob)` BEFORE returning a reply;
//   2. Fails closed with the 4-byte zero-length error sentinel `[0, 0, 0, 0]`
//      and re-marks the store dirty (`markChannelsDirty`) when `save()` fails;
//   3. Keeps failing closed on subsequent requests (even non-mutating ones)
//      until a save succeeds;
//   4. Recovers once `save()` succeeds and persists a reloadable blob;
//   5. Serializes `armChannel()` persistence ahead of a following frame reply.
//
// Usage: node test/sdk_persist.mjs   (after `./build.sh web web/pkg` in wasm/)

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SeqlnSigner } from '../sdk/seqln-signer-sdk.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const WASM = readFileSync(join(HERE, '..', 'web', 'pkg', 'seqln_signer_wasm_bg.wasm'));

const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const PEER = Buffer.alloc(33, 2);
const DBID = 1n;

const be = (n, w) => {
  const b = Buffer.alloc(w);
  if (w === 2) b.writeUInt16BE(n);
  else if (w === 4) b.writeUInt32BE(n);
  else b.writeBigUInt64BE(BigInt(n));
  return b;
};
const le = (n, w) => {
  const b = Buffer.alloc(w);
  if (w === 4) b.writeUInt32LE(n);
  else b.writeBigUInt64LE(BigInt(n));
  return b;
};
function frame(msg, isMain) {
  const hdr = isMain
    ? Buffer.concat([Buffer.from([1]), le(0, 8), le(0, 8)])
    : Buffer.concat([Buffer.from([0]), PEER, le(DBID, 8), le(0, 8)]);
  const payload = Buffer.concat([hdr, msg]);
  return new Uint8Array(Buffer.concat([le(payload.length, 4), payload]));
}
const initMsg = () =>
  Buffer.concat([be(11, 2), be(0x043587cf, 4), be(0x04358394, 4), Buffer.alloc(32), Buffer.alloc(5), be(5, 4), be(6, 4)]);
const gpcpMsg = (n) => Buffer.concat([be(18, 2), be(n, 8)]);
const setupChannelMsg = () => {
  const parts = [
    be(31, 2),          // HSMD_SETUP_CHANNEL
    Buffer.from([1]),   // is_outbound
    be(1_000_000, 8),   // channel_value_sat
    be(0, 8),           // push_msat
    Buffer.alloc(32, 0x44), // funding_txid
    be(0, 2),           // funding_txout
    be(144, 2),         // to_self_delay
    be(0, 2),           // local_shutdown_script len
    Buffer.from([0]),   // has_local_shutdown_wallet_index
  ];
  for (let i = 1; i <= 5; i++) parts.push(Buffer.concat([Buffer.from([0x02]), Buffer.alloc(32, i)]));
  parts.push(
    be(144, 2),         // remote_to_self_delay
    be(0, 2),           // remote_shutdown_script len
    be(2, 2),           // channel_type len
    Buffer.from([0x10, 0x00]), // option_static_remotekey
  );
  return Buffer.concat(parts);
};

let failed = 0;
const check = (ok, what) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${what}`);
  if (!ok) failed++;
};
const isSentinel = (r) => r instanceof Uint8Array && r.length === 4 && r[0] === 0 && r[1] === 0 && r[2] === 0 && r[3] === 0;

// 1. Async save() is awaited before reply leaves.
{
  let savedBlob = null;
  let releaseSave = null;
  let saveStarted = false;
  const s = await SeqlnSigner.fromMnemonic(MNEMONIC, {
    wasm: WASM,
    channelStore: {
      load: async () => null,
      save: (blob) => {
        saveStarted = true;
        return new Promise((res) => {
          releaseSave = () => { savedBlob = new Uint8Array(blob); res(); };
        });
      },
    },
  });
  s.setPolicy('enforce');
  const initReply = await s._handleFrame(frame(initMsg(), true));
  check(initReply.length > 4 && !saveStarted, 'INIT does not dirty store');

  let settled = false;
  const p = s._handleFrame(frame(setupChannelMsg(), false)).then((r) => { settled = true; return r; });
  await new Promise((r) => setTimeout(r, 20));
  check(saveStarted && !settled, '_handleFrame awaits async channelStore.save() before replying');
  releaseSave();
  const setupReply = await p;
  check(settled && setupReply.length > 4 && savedBlob && savedBlob.length > 0, 'reply resolves after async save completes');
}

// 2. save() failure fails closed with [0,0,0,0], keeps dirty, refuses next non-mutating frame, then recovers.
{
  let shouldFail = true;
  let saveCalls = 0;
  let persisted = null;
  const rejects = [];
  const reqs = [];
  const s = await SeqlnSigner.fromMnemonic(MNEMONIC, {
    wasm: WASM,
    onReject: (r) => rejects.push(r),
    onRequest: (r) => reqs.push(r),
    channelStore: {
      load: async () => null,
      save: async (blob) => {
        saveCalls += 1;
        if (shouldFail) throw new Error('quota exceeded');
        persisted = new Uint8Array(blob);
      },
    },
  });
  s.setPolicy('enforce');
  await s._handleFrame(frame(initMsg(), true));

  // Mutating frame with failing save -> 4-byte sentinel, store stays dirty.
  const r1 = await s._handleFrame(frame(setupChannelMsg(), false));
  check(isSentinel(r1), 'failed save returns 4-byte zero-length error sentinel');
  check(saveCalls === 1, 'save() was attempted on dirty frame');
  check(rejects.length === 1 && rejects[0].reason.includes('not persisted'), 'onReject reports persistence failure');
  check(reqs[reqs.length - 1].rejected === true && reqs[reqs.length - 1].replyBytes === 0, 'onRequest marks reply rejected');

  // Non-mutating frame while save still fails -> STILL attempts save and returns sentinel.
  const r2 = await s._handleFrame(frame(gpcpMsg(0), false));
  check(isSentinel(r2), 'subsequent non-mutating frame stays refused while store is unsaved');
  check(saveCalls === 2, 'markChannelsDirty() caused retry on subsequent request');

  // Storage recovers -> next frame saves and replies normally.
  shouldFail = false;
  const r3 = await s._handleFrame(frame(gpcpMsg(0), false));
  check(r3.length > 4 && saveCalls === 3 && persisted !== null, 'once save succeeds, request persists store and replies');

  // Fresh signer restores the persisted channel cleanly.
  const s2 = await SeqlnSigner.fromMnemonic(MNEMONIC, {
    wasm: WASM,
    channelStore: { load: async () => persisted, save: async () => {} },
  });
  check(s2.hasChannel(PEER.toString('hex'), 1), 'persisted blob restores channel on reload');
}

// 3. armChannel() async save serializes ahead of a subsequent _handleFrame() reply.
{
  let releaseSave = null;
  let failArmSave = true;
  let calls = 0;
  const s = await SeqlnSigner.fromMnemonic(MNEMONIC, {
    wasm: WASM,
    channelStore: {
      load: async () => null,
      save: () => {
        calls += 1;
        if (calls === 1) {
          return new Promise((res, rej) => {
            releaseSave = () => (failArmSave ? rej(new Error('arm save failed')) : res());
          });
        }
        return Promise.reject(new Error('still unwritable'));
      },
    },
  });
  s.setPolicy('enforce');
  await s._handleFrame(frame(initMsg(), true));
  const added = s.armChannel({
    peerId: PEER.toString('hex'),
    dbid: 7,
    fundingSats: 1_000_000,
    fundingTxid: '44'.repeat(32),
    fundingOutnum: 0,
    localToSelfDelay: 144,
    remoteToSelfDelay: 144,
    revocation: '02' + '01'.repeat(32),
    payment: '02' + '02'.repeat(32),
    htlc: '02' + '03'.repeat(32),
    delayed: '02' + '04'.repeat(32),
    funding: '02' + '05'.repeat(32),
  });
  check(added === true, 'armChannel added channel');
  let frameDone = false;
  const p = s._handleFrame(frame(gpcpMsg(0), false)).then((r) => { frameDone = true; return r; });
  await new Promise((r) => setTimeout(r, 20));
  check(!frameDone, 'subsequent _handleFrame waits for in-flight armChannel save');
  releaseSave();
  const r = await p;
  check(isSentinel(r) && calls === 2, 'failed armChannel save keeps store dirty and fails closed on next frame');
}

if (failed) {
  console.log(`${failed} FAILED`);
  process.exit(1);
}
console.log('ALL PASS');
