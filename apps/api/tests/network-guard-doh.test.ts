/**
 * The network guard with DNS over HTTPS (for Cloudflare Workers): the same
 * rules must apply to the answers, and a lookup that half-fails must fail
 * closed. Also covers IPv4-mapped IPv6 spellings of the metadata address.
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { NetworkGuard } from '../src/security/network-guard.js';
import { dohResolve, dohResolveSrv } from '../src/security/dns-over-https.js';

type Answers = Record<string, { Status?: number; Answer?: Array<{ type: number; data: string }> } | 'fail'>;

/** A fake resolver keyed by "name/type". */
function fakeFetch(answers: Answers, seen: string[] = []): typeof fetch {
  return (async (input: any) => {
    const url = new URL(String(input));
    const key = `${url.searchParams.get('name')}/${url.searchParams.get('type')}`;
    seen.push(url.origin + url.pathname);
    const found = answers[key];
    if (found === 'fail') {
      return new Response('nope', { status: 502 });
    }
    return new Response(JSON.stringify(found ?? { Status: 0 }));
  }) as typeof fetch;
}

describe('DNS over HTTPS lookups', () => {
  it('returns A and AAAA answers and skips CNAME records', async () => {
    const seen: string[] = [];
    const doFetch = fakeFetch(
      {
        'db.example.com/1': { Status: 0, Answer: [{ type: 5, data: 'real.example.net.' }, { type: 1, data: '93.184.216.34' }] },
        'db.example.com/28': { Status: 0, Answer: [{ type: 28, data: '2606:2800:220:1::1' }] },
      },
      seen,
    );
    assert.deepEqual(await dohResolve('db.example.com', doFetch), ['93.184.216.34', '2606:2800:220:1::1']);
    assert.deepEqual([...new Set(seen)], ['https://cloudflare-dns.com/dns-query']);
  });

  it('fails when the name does not exist, or has no address', async () => {
    await assert.rejects(dohResolve('gone.example.com', fakeFetch({ 'gone.example.com/1': { Status: 3 }, 'gone.example.com/28': { Status: 3 } })));
    await assert.rejects(dohResolve('empty.example.com', fakeFetch({})), /no addresses/);
  });

  it('fails closed when one of the two lookups fails', async () => {
    const doFetch = fakeFetch({
      'half.example.com/1': 'fail',
      'half.example.com/28': { Status: 0, Answer: [{ type: 28, data: '2606:2800:220:1::1' }] },
    });
    await assert.rejects(dohResolve('half.example.com', doFetch));
  });

  it('reads SRV targets and drops the trailing dot', async () => {
    const doFetch = fakeFetch({
      '_mongodb._tcp.c0.example.net/33': {
        Status: 0,
        Answer: [
          { type: 33, data: '0 0 27017 shard-00.example.net.' },
          { type: 33, data: '0 0 27017 shard-01.example.net.' },
        ],
      },
    });
    assert.deepEqual(await dohResolveSrv('_mongodb._tcp.c0.example.net', doFetch), [
      'shard-00.example.net',
      'shard-01.example.net',
    ]);
  });

  it('sends only the host name, never a path or credentials', async () => {
    const urls: string[] = [];
    const doFetch = (async (input: any) => {
      urls.push(String(input));
      return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }));
    }) as typeof fetch;
    await dohResolve('db.example.com', doFetch);
    assert.ok(urls.every((u) => u.startsWith('https://cloudflare-dns.com/dns-query?name=db.example.com&type=')));
  });
});

describe('the guard applies its rules to DNS over HTTPS answers', () => {
  const guardFor = (answers: Answers, allowPrivateNetworks: boolean) => {
    const original = globalThis.fetch;
    globalThis.fetch = fakeFetch(answers);
    const guard = new NetworkGuard({ allowPrivateNetworks, dnsOverHttps: true });
    return { guard, restore: () => (globalThis.fetch = original) };
  };
  const one = (name: string, v4: string[], v6: string[] = []): Answers => ({
    [`${name}/1`]: { Status: 0, Answer: v4.map((data) => ({ type: 1, data })) },
    [`${name}/28`]: { Status: 0, Answer: v6.map((data) => ({ type: 28, data })) },
  });

  it('allows a public host', async () => {
    const { guard, restore } = guardFor(one('ok.example.com', ['93.184.216.34']), false);
    try {
      assert.equal(await guard.vet('ok.example.com'), '93.184.216.34');
    } finally {
      restore();
    }
  });

  it('refuses a name that points at private space, unless allowed', async () => {
    for (const [allow, ok] of [[false, false], [true, true]] as const) {
      const { guard, restore } = guardFor(one('in.example.com', ['10.0.0.5']), allow);
      try {
        if (ok) await guard.assertAllowed('in.example.com');
        else await assert.rejects(guard.assertAllowed('in.example.com'), /Private network/);
      } finally {
        restore();
      }
    }
  });

  it('refuses the metadata address even when private networks are allowed, in every spelling', async () => {
    for (const bad of ['169.254.169.254', '::ffff:169.254.169.254', '::ffff:a9fe:a9fe', '::FFFF:A9FE:A9FE', 'fe80::1', 'fd00:ec2::254']) {
      const v6 = bad.includes(':');
      const { guard, restore } = guardFor(one('meta.example.com', v6 ? [] : [bad], v6 ? [bad] : []), true);
      try {
        await assert.rejects(guard.assertAllowed('meta.example.com'), /not allowed/, bad);
      } finally {
        restore();
      }
    }
  });

  it('refuses one private record among public ones (rebinding-style split answers)', async () => {
    const { guard, restore } = guardFor(one('mix.example.com', ['93.184.216.34', '192.168.1.9']), false);
    try {
      await assert.rejects(guard.assertAllowed('mix.example.com'), /Private network/);
    } finally {
      restore();
    }
  });

  it('refuses mapped private IPv6 when private networks are not allowed', async () => {
    const { guard, restore } = guardFor(one('m6.example.com', [], ['::ffff:a00:1']), false);
    try {
      await assert.rejects(guard.assertAllowed('m6.example.com'), /Private network/);
    } finally {
      restore();
    }
  });

  it('vets every SRV target', async () => {
    const answers: Answers = {
      '_mongodb._tcp.c.example.net/33': { Status: 0, Answer: [{ type: 33, data: '0 0 27017 a.example.net.' }, { type: 33, data: '0 0 27017 b.example.net.' }] },
      ...one('a.example.net', ['93.184.216.34']),
      ...one('b.example.net', ['169.254.169.254']),
    };
    const { guard, restore } = guardFor(answers, true);
    try {
      await assert.rejects(guard.assertSrvAllowed('c.example.net', '_mongodb._tcp'), /not allowed/);
    } finally {
      restore();
    }
  });

  it('says the name could not be resolved when DNS over HTTPS fails', async () => {
    const { guard, restore } = guardFor({ 'x.example.com/1': 'fail', 'x.example.com/28': 'fail' }, false);
    try {
      await assert.rejects(guard.assertAllowed('x.example.com'), /could not be resolved/);
    } finally {
      restore();
    }
  });
});
