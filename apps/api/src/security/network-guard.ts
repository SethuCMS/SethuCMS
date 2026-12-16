/**
 * Keeps the gateway from being used to reach things it should not.
 *
 * Anyone who can add a connection can make the gateway open a network
 * connection to a host of their choosing. Without a check, that host could be
 * the cloud metadata service (which hands out credentials) or an internal
 * system. Before connecting we resolve the host name and refuse private,
 * loopback and link-local addresses, unless the operator allowed them.
 *
 * The cloud metadata addresses stay blocked even when private networks are
 * allowed.
 */
import { isIP } from 'node:net';
import { errors } from '@sethucms/core';
import { dohResolve, dohResolveSrv } from './dns-over-https.js';

/** Settings for {@link NetworkGuard}. */
export interface NetworkGuardOptions {
  /**
   * Allow private/loopback addresses (development, or databases inside your own
   * network).
   */
  allowPrivateNetworks: boolean;
  /**
   * Resolve names with DNS over HTTPS instead of the system resolver, for
   * hosts that have none (Cloudflare Workers). The same rules apply to the
   * answers.
   */
  dnsOverHttps?: boolean;
  /** Replace DNS, for tests. */
  resolve?: (host: string) => Promise<string[]>;
  /** Replace SRV lookups, for tests. Returns the target host names. */
  resolveSrv?: (name: string) => Promise<string[]>;
}

// A +srv name lists the real servers. Atlas lists 3; the cap stops a
// hostile record from making the gateway resolve thousands of names.
const MAX_SRV_TARGETS = 20;

/** Split a dotted-quad into octets; null if not valid IPv4. */
function parseIPv4(address: string): number[] | null {
  const parts = address.split('.').map(Number);
  return parts.length === 4 &&
    parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
    ? parts
    : null;
}

/**
 * The IPv4 address inside an IPv4-mapped IPv6 address, in either spelling
 * ("::ffff:10.0.0.1" or "::ffff:a00:1"), or null.
 */
function mappedIPv4(address: string): string | null {
  const lower = address.toLowerCase();
  if (!lower.startsWith('::ffff:')) {
    return null;
  }
  const rest = lower.slice(7);
  if (parseIPv4(rest)) {
    return rest;
  }
  const hex = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(rest);
  if (!hex) {
    return null;
  }
  const high = parseInt(hex[1] as string, 16);
  const low = parseInt(hex[2] as string, 16);
  return `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`;
}

/** Addresses nobody should reach through the gateway, ever. */
function isAlwaysBlocked(address: string): boolean {
  const mapped = mappedIPv4(address);
  if (mapped) {
    // Judged as the IPv4 inside, so it cannot hide the metadata address.
    return isAlwaysBlocked(mapped);
  }
  const v4 = parseIPv4(address);
  if (v4) {
    // Compare octets, not strings: "169.254.x.x" must not be spoofable.
    return v4[0] === 169 && v4[1] === 254;
  } // link-local, includes 169.254.169.254 metadata
  const lower = address.toLowerCase();
  return lower.startsWith('fe80:') || lower === 'fd00:ec2::254';
}

/** True for RFC1918, loopback, CGNAT and IPv6 local ranges. */
function isPrivate(address: string): boolean {
  const v4 = parseIPv4(address);
  if (v4) {
    const [a, b] = v4 as [number, number, number, number];
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  const lower = address.toLowerCase();
  // IPv4-mapped IPv6 (::ffff:10.0.0.1) must be judged as the IPv4 inside,
  // otherwise it would slip past the private-range check.
  const mapped = mappedIPv4(lower);
  if (mapped) {
    return isPrivate(mapped) || isAlwaysBlocked(mapped);
  }
  return (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80')
  );
}

/**
 * Vets database host names before the gateway connects to them (SSRF
 * defence). Create one per process with the operator policy.
 */
export class NetworkGuard {
  private readonly resolve: (host: string) => Promise<string[]>;
  private readonly resolveSrvTargets: (name: string) => Promise<string[]>;

  constructor(private readonly options: NetworkGuardOptions) {
    // The system resolver is loaded only when it is used, so a build for a
    // host without node:dns never needs it.
    const dns = async (): Promise<typeof import('node:dns/promises')> =>
      import('node:dns/promises');
    this.resolve =
      options.resolve ??
      (options.dnsOverHttps
        ? (host) => dohResolve(host)
        : async (host) =>
            (await (await dns()).lookup(host, { all: true })).map(
              (entry) => entry.address,
            ));
    this.resolveSrvTargets =
      options.resolveSrv ??
      (options.dnsOverHttps
        ? (name) => dohResolveSrv(name)
        : async (name) =>
            (await (await dns()).resolveSrv(name)).map((record) => record.name));
  }

  /**
   * Vet a DNS seed list name, such as a MongoDB Atlas `mongodb+srv` host.
   *
   * Such a name usually has no address of its own (so `assertAllowed` would
   * say it cannot be resolved). It has SRV records naming the real servers
   * instead, and the driver connects to those. So we look up the SRV records
   * and vet every server they name, with the same rules as any other host.
   *
   * @param host The name the user typed, for example cluster0.ab12c.mongodb.net
   * @param service The SRV service prefix, for example "_mongodb._tcp"
   */
  async assertSrvAllowed(host: string, service: string): Promise<void> {
    if (isIP(host)) {
      throw errors.validation('A +srv address must be a host name, not an IP address');
    }
    let targets: string[];
    try {
      targets = await this.resolveSrvTargets(`${service}.${host}`);
    } catch {
      throw errors.validation('The database host name could not be resolved');
    }
    if (targets.length === 0) {
      throw errors.validation('The database host name could not be resolved');
    }
    if (targets.length > MAX_SRV_TARGETS) {
      throw errors.validation('The database host lists too many servers');
    }
    for (const target of targets) {
      await this.vet(target);
    }
  }

  /** Throws a VALIDATION_FAILED error when the host is not allowed. */
  async assertAllowed(host: string): Promise<void> {
    await this.vet(host);
  }

  /**
   * Check the host and return the address to connect to. Connect to THIS
   * address, not to the name again, so the name cannot point somewhere else a
   * moment later (DNS rebinding).
   */
  async vet(host: string): Promise<string> {
    let addresses: string[];
    if (isIP(host)) {
      addresses = [host];
    } else {
      try {
        addresses = await this.resolve(host);
      } catch {
        throw errors.validation('The database host name could not be resolved');
      }
    }
    if (addresses.length === 0) {
      throw errors.validation('The database host name could not be resolved');
    }

    // Check every resolved address, not just the first: a name with one
    // public and one internal record must still be refused.
    for (const address of addresses) {
      if (isAlwaysBlocked(address)) {
        throw errors.validation('That network address is not allowed');
      }
      if (!this.options.allowPrivateNetworks && isPrivate(address)) {
        throw errors.validation(
          'Private network addresses are not allowed. Ask the operator to set SETHUCMS_ALLOW_PRIVATE_NETWORKS.',
        );
      }
    }
    return addresses[0] as string;
  }
}
