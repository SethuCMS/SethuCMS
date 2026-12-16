// Firestore over REST (store/firestore-rest.ts) against a fake of the REST
// API: value encoding, the state store, the shared state store, the audit
// sink, transactions that retry, and sign-in with a service-account key.
// Whether the real Google service answers the same way is NOT covered here.

import assert from 'node:assert/strict';
import { generateKeyPairSync, createVerify } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import type { AuditEntry } from '../src/audit.js';
import {
  FirestoreAuditSink,
  FirestoreStateStore,
  SharedFirestoreStateStore,
} from '../src/store/firestore.js';
import { decodeValue, encodeFields, encodeValue, openFirestoreRest } from '../src/store/firestore-rest.js';
import { FakeFirestoreRest } from './fake-firestore-rest.js';

const connection = (id: string): any => ({
  id,
  name: `Connection ${id}`,
  adapterType: 'memory',
  mode: 'read_only',
  config: { 'odd.key': 1, nested: { a: [1, 2] } },
  credentials: 'encrypted-blob',
  exposed: ['notes'],
  known: [],
  createdAt: '2026-10-10T00:00:00.000Z',
  updatedAt: '2026-10-10T00:00:00.000Z',
});

describe('Firestore REST values', () => {
  it('encodes each type the way Firestore expects', () => {
    assert.deepEqual(encodeValue('a'), { stringValue: 'a' });
    assert.deepEqual(encodeValue(true), { booleanValue: true });
    assert.deepEqual(encodeValue(null), { nullValue: null });
    assert.deepEqual(encodeValue(7), { integerValue: '7' });
    assert.deepEqual(encodeValue(1.5), { doubleValue: 1.5 });
    assert.deepEqual(encodeValue([1, 'x']), {
      arrayValue: { values: [{ integerValue: '1' }, { stringValue: 'x' }] },
    });
    assert.deepEqual(encodeFields({ a: 1, b: undefined }), { a: { integerValue: '1' } });
    assert.throws(() => encodeValue(() => 1), /cannot store/);
  });

  it('round-trips nested data', () => {
    const data = { n: 3, f: 0.25, s: 'x', b: false, z: null, arr: [1, { k: 'v' }], m: { deep: { ok: true } } };
    assert.deepEqual(decodeValue(encodeValue(data)), data);
  });
});

describe('state in Firestore over REST', () => {
  let fake: FakeFirestoreRest;
  before(async () => {
    fake = new FakeFirestoreRest('demo');
    await fake.start();
  });
  after(() => fake.stop());
  const open = () => openFirestoreRest({ projectId: 'demo', emulatorHost: fake.host });

  it('survives a restart, with odd keys and nested data intact', async () => {
    const a = await FirestoreStateStore.open(open(), 'r1', { owner: 'a' });
    await a.update((state) => {
      state.connections['conn_1'] = connection('conn_1');
      state.connections['a/b c'] = connection('a/b c');
    });
    await a.release();
    const b = await FirestoreStateStore.open(open(), 'r1', { owner: 'b' });
    assert.equal(b.read().connections['conn_1']?.name, 'Connection conn_1');
    assert.deepEqual(b.read().connections['conn_1']?.config, { 'odd.key': 1, nested: { a: [1, 2] } });
    assert.ok(b.read().connections['a/b c']);
    await b.release();
  });

  it('refuses a second gateway while the first holds the lease', async () => {
    const a = await FirestoreStateStore.open(open(), 'r2', { owner: 'a' });
    await assert.rejects(FirestoreStateStore.open(open(), 'r2', { owner: 'b' }));
    await a.release();
  });

  it('removes what was deleted', async () => {
    const store = await FirestoreStateStore.open(open(), 'r3', { owner: 'a' });
    await store.update((s) => {
      s.connections['c1'] = connection('c1');
      s.connections['c2'] = connection('c2');
    });
    await store.update((s) => {
      delete s.connections['c1'];
    });
    assert.deepEqual([...(fake.collections.get('r3_connections')?.keys() ?? [])], ['c2']);
    await store.release();
  });

  it('two shared-state instances see each other and lose no writes', async () => {
    const a = await SharedFirestoreStateStore.open(open(), 'r4', { staleMs: 0 });
    const b = await SharedFirestoreStateStore.open(open(), 'r4', { staleMs: 0 });
    await Promise.all([
      a.update((s) => {
        s.connections['from_a'] = connection('from_a');
      }),
      b.update((s) => {
        s.connections['from_b'] = connection('from_b');
      }),
    ]);
    await a.fresh();
    await b.fresh();
    for (const store of [a, b]) {
      assert.ok(store.read().connections['from_a'], 'a is present');
      assert.ok(store.read().connections['from_b'], 'b is present');
    }
  });

  it('retries a transaction that Firestore aborts', async () => {
    const store = await SharedFirestoreStateStore.open(open(), 'r5', { staleMs: 0 });
    fake.abortCommits = 2;
    await store.update((s) => {
      s.connections['c1'] = connection('c1');
    });
    assert.equal(fake.abortCommits, 0);
    assert.ok(store.read().connections['c1']);
  });

  it('keeps the audit log in order, pages through it, and reads newest first', async () => {
    const entry = (n: number): AuditEntry => ({
      id: `a${n}`,
      at: new Date(1_700_000_000_000 + n).toISOString(),
      actor: 'tok_1',
      operation: 'test',
      target: `thing:${n}`,
    });
    let now = 1_700_000_000_000;
    const sink = new FirestoreAuditSink(open(), 'r6', { chain: 'aaaa', pageSize: 2, now: () => (now += 10) });
    for (let n = 0; n < 5; n += 1) await sink.append(entry(n));
    // pageSize 2 over 5 entries means three pages, so startAfter is exercised.
    const chains: Array<{ chain: string; entries: AuditEntry[] }> = [];
    for await (const c of sink.chains()) chains.push(c);
    assert.equal(chains.length, 1);
    assert.deepEqual(chains[0]!.entries.map((e) => e.id), ['a0', 'a1', 'a2', 'a3', 'a4']);
    // Newest first, ordered by a field other than the document id.
    assert.deepEqual((await sink.latest(3)).map((e) => e.id), ['a4', 'a3', 'a2']);
    const queries = fake.requests.filter((r) => r.endsWith(':runQuery')).length;
    assert.ok(queries >= 4, `expected paged queries, saw ${queries}`);
  });

  it('sends a bearer token on every request, and errors never carry the body', async () => {
    assert.equal(fake.badAuth, 0);
    const fs = openFirestoreRest({ projectId: 'other', emulatorHost: fake.host });
    await assert.rejects(fs.collection('x').doc('y').set({ a: 1 }), (error: Error) => {
      assert.match(error.message, /Firestore request failed \(HTTP 404/);
      assert.ok(!error.message.includes('"a"'));
      return true;
    });
  });
});

describe('Firestore REST sign-in', () => {
  it('signs a JWT with the service-account key and reuses the token until it nears expiry', async () => {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const key = JSON.stringify({ client_email: 'svc@demo.iam.gserviceaccount.com', private_key: pem });
    let tokenCalls = 0;
    let verified = false;
    let clock = 1_800_000_000_000;
    const seen: string[] = [];
    const fakeFetch = (async (input: any, init?: RequestInit) => {
      const url = String(input);
      if (url === 'https://oauth2.googleapis.com/token') {
        tokenCalls += 1;
        const assertion = new URLSearchParams(String(init?.body)).get('assertion') ?? '';
        const [h, c, s] = assertion.split('.') as [string, string, string];
        const claims = JSON.parse(Buffer.from(c, 'base64url').toString());
        assert.equal(JSON.parse(Buffer.from(h, 'base64url').toString()).alg, 'RS256');
        assert.equal(claims.iss, 'svc@demo.iam.gserviceaccount.com');
        assert.equal(claims.scope, 'https://www.googleapis.com/auth/datastore');
        verified = createVerify('RSA-SHA256').update(`${h}.${c}`).verify(publicKey, Buffer.from(s, 'base64url'));
        return new Response(JSON.stringify({ access_token: `tok${tokenCalls}`, expires_in: 3600 }));
      }
      seen.push(String((init?.headers as Record<string, string>)['Authorization']));
      return new Response(JSON.stringify({ name: 'projects/demo/databases/(default)/documents/c/d', fields: {} }));
    }) as typeof fetch;
    const fs = openFirestoreRest({ projectId: 'demo', credentialsJson: key }, { fetch: fakeFetch, now: () => clock });
    await fs.collection('c').doc('d').get();
    await fs.collection('c').doc('d').get();
    assert.equal(tokenCalls, 1, 'second request reuses the token');
    assert.ok(verified, 'the signature checks out against the public key');
    clock += 3_550_000; // inside the last minute
    await fs.collection('c').doc('d').get();
    assert.equal(tokenCalls, 2, 'a new token is fetched shortly before expiry');
    assert.deepEqual(seen, ['Bearer tok1', 'Bearer tok1', 'Bearer tok2']);
  });

  it('rejects a key that is not a service-account key, without echoing it', () => {
    assert.throws(
      () => openFirestoreRest({ projectId: 'demo', credentialsJson: '{"private_key":"SECRET-VALUE"}' }),
      (error: Error) => /service-account key/.test(error.message) && !error.message.includes('SECRET-VALUE'),
    );
  });
});
