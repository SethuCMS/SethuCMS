/**
 * DNS lookups over HTTPS, for hosts with no system resolver the gateway can
 * call (Cloudflare Workers). They feed the same network guard, which applies
 * the same rules to the answers: private, loopback and metadata addresses are
 * refused whichever way the name was resolved.
 *
 * Uses the JSON API of a public resolver with `fetch` only. The resolver is
 * fixed in code, never taken from user input, and only host names are sent.
 */
const ENDPOINT = 'https://cloudflare-dns.com/dns-query';
const TIMEOUT_MS = 5000;
const TYPE = { A: 1, AAAA: 28, SRV: 33 } as const;

interface DohAnswer {
  type: number;
  data: string;
}
interface DohReply {
  Status: number;
  Answer?: DohAnswer[];
}

type Fetch = typeof fetch;

async function ask(name: string, type: keyof typeof TYPE, doFetch: Fetch): Promise<DohAnswer[]> {
  const url = `${ENDPOINT}?name=${encodeURIComponent(name)}&type=${TYPE[type]}`;
  const res = await doFetch(url, {
    headers: { Accept: 'application/dns-json' },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) {
    throw new Error(`DNS over HTTPS failed (HTTP ${res.status})`);
  }
  const reply = (await res.json()) as DohReply;
  // 0 = answered (possibly empty); 3 = the name does not exist.
  if (reply.Status !== 0) {
    throw new Error(`DNS answered with status ${reply.Status}`);
  }
  // A CNAME chain comes back as extra records; keep only the asked type.
  return (reply.Answer ?? []).filter((answer) => answer.type === TYPE[type]);
}

/** Every IPv4 and IPv6 address of a host. Fails when there are none. */
export async function dohResolve(host: string, doFetch: Fetch = fetch): Promise<string[]> {
  // Both families must answer. If one lookup failed, an unchecked address of
  // that family could still be what the database driver connects to, so the
  // whole lookup fails instead of passing on half of the answer.
  const [v4, v6] = await Promise.all([ask(host, 'A', doFetch), ask(host, 'AAAA', doFetch)]);
  const addresses = [...v4, ...v6].map((answer) => answer.data);
  if (addresses.length === 0) {
    throw new Error('no addresses');
  }
  return addresses;
}

/** The server names an SRV record points to, without the trailing dot. */
export async function dohResolveSrv(name: string, doFetch: Fetch = fetch): Promise<string[]> {
  const answers = await ask(name, 'SRV', doFetch);
  // Each answer reads "priority weight port target."
  return answers
    .map((answer) => answer.data.trim().split(/\s+/)[3] ?? '')
    .map((target) => target.replace(/\.$/, ''))
    .filter(Boolean);
}
