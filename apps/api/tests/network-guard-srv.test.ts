/**
 * MongoDB Atlas `mongodb+srv` hosts have no address of their own, only SRV
 * records naming the real servers. The guard must vet those servers instead
 * of failing with "could not be resolved" (the bug this file covers), and
 * must still refuse an SRV record that points somewhere private or blocked.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { builtInAdapters } from '../src/connections/adapters.js';
import { NetworkGuard } from '../src/security/network-guard.js';

// Fake DNS: SRV names -> target hosts, host names -> addresses.
function fakeDns(
  srv: Record<string, string[]>,
  addresses: Record<string, string[]>,
) {
  return {
    resolveSrv: async (name: string) => {
      const found = srv[name];
      if (!found) {
        throw new Error('ENOTFOUND');
      }
      return found;
    },
    resolve: async (host: string) => {
      const found = addresses[host];
      if (!found) {
        throw new Error('ENOTFOUND');
      }
      return found;
    },
  };
}

const ATLAS = {
  '_mongodb._tcp.cluster0.ab12c.mongodb.net': [
    'cluster0-shard-00-00.ab12c.mongodb.net',
    'cluster0-shard-00-01.ab12c.mongodb.net',
    'cluster0-shard-00-02.ab12c.mongodb.net',
  ],
};
const PUBLIC = {
  'cluster0-shard-00-00.ab12c.mongodb.net': ['35.200.1.10'],
  'cluster0-shard-00-01.ab12c.mongodb.net': ['35.200.1.11'],
  'cluster0-shard-00-02.ab12c.mongodb.net': ['35.200.1.12'],
};

describe('network guard: mongodb+srv hosts', () => {
  it('accepts an Atlas name whose servers are all public', async () => {
    const guard = new NetworkGuard({
      allowPrivateNetworks: false,
      ...fakeDns(ATLAS, PUBLIC),
    });
    await guard.assertSrvAllowed('cluster0.ab12c.mongodb.net', '_mongodb._tcp');
  });

  it('the plain check still fails for the same name (why SRV is needed)', async () => {
    const guard = new NetworkGuard({
      allowPrivateNetworks: false,
      ...fakeDns(ATLAS, PUBLIC),
    });
    await assert.rejects(
      guard.assertAllowed('cluster0.ab12c.mongodb.net'),
      /could not be resolved/,
    );
  });

  it('refuses when one listed server is private', async () => {
    const guard = new NetworkGuard({
      allowPrivateNetworks: false,
      ...fakeDns(ATLAS, {
        ...PUBLIC,
        'cluster0-shard-00-02.ab12c.mongodb.net': ['10.0.0.5'],
      }),
    });
    await assert.rejects(
      guard.assertSrvAllowed('cluster0.ab12c.mongodb.net', '_mongodb._tcp'),
      /Private network addresses are not allowed/,
    );
  });

  it('refuses a server pointing at cloud metadata, even with private networks allowed', async () => {
    const guard = new NetworkGuard({
      allowPrivateNetworks: true,
      ...fakeDns(ATLAS, {
        ...PUBLIC,
        'cluster0-shard-00-01.ab12c.mongodb.net': ['169.254.169.254'],
      }),
    });
    await assert.rejects(
      guard.assertSrvAllowed('cluster0.ab12c.mongodb.net', '_mongodb._tcp'),
      /not allowed/,
    );
  });

  it('says the name could not be resolved when there are no SRV records', async () => {
    const guard = new NetworkGuard({
      allowPrivateNetworks: false,
      ...fakeDns({}, PUBLIC),
    });
    await assert.rejects(
      guard.assertSrvAllowed('missing.example.net', '_mongodb._tcp'),
      /could not be resolved/,
    );
  });

  it('refuses an IP address given as a +srv host', async () => {
    const guard = new NetworkGuard({
      allowPrivateNetworks: false,
      ...fakeDns(ATLAS, PUBLIC),
    });
    await assert.rejects(
      guard.assertSrvAllowed('35.200.1.10', '_mongodb._tcp'),
      /must be a host name/,
    );
  });

  it('refuses a record listing too many servers', async () => {
    const many = Array.from({ length: 25 }, (_, i) => `s${i}.example.net`);
    const guard = new NetworkGuard({
      allowPrivateNetworks: false,
      ...fakeDns(
        { '_mongodb._tcp.big.example.net': many },
        Object.fromEntries(many.map((h) => [h, ['35.200.1.10']])),
      ),
    });
    await assert.rejects(
      guard.assertSrvAllowed('big.example.net', '_mongodb._tcp'),
      /too many servers/,
    );
  });
});

describe('MongoDB adapter kind: which check applies', () => {
  const mongo = builtInAdapters(undefined, {})['mongodb']!;

  it('asks for an SRV check when srv is on', () => {
    assert.deepEqual(
      mongo.networkSrv?.({ host: 'cluster0.ab12c.mongodb.net', srv: true }),
      { host: 'cluster0.ab12c.mongodb.net', service: '_mongodb._tcp' },
    );
  });

  it('keeps the plain host check when srv is off', () => {
    assert.equal(mongo.networkSrv?.({ host: 'db.example.net' }), null);
    assert.equal(mongo.networkHost({ host: 'db.example.net' }), 'db.example.net');
  });
});
