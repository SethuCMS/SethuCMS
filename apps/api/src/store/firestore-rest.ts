/**
 * Firestore over its REST API, for hosts where the gRPC driver cannot run
 * (Cloudflare Workers). It implements the same small `FirestoreLike`
 * interface as the real driver, so the state store, the audit sink and the
 * change feed use it unchanged.
 *
 * Only `fetch` and Web Crypto are used. Nothing here needs Node.
 *
 * Auth, in this order:
 *  - the local emulator (no auth),
 *  - a service-account key (RS256 JWT signed with Web Crypto, exchanged for
 *    an access token),
 *  - the Google metadata server (Cloud Run and other Google hosts).
 *
 * Errors never include request bodies, tokens or keys.
 */
import type {
  FirestoreLike,
  FirestoreSettings,
  FsBatch,
  FsCollection,
  FsDocRef,
  FsQuery,
  FsQuerySnapshot,
  FsSnapshot,
  FsTransaction,
} from './firestore-client.js';

const SCOPE = 'https://www.googleapis.com/auth/datastore';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const METADATA_URL =
  'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token';
const MAX_TRANSACTION_ATTEMPTS = 5;

export interface RestDeps {
  /** Defaults to the global `fetch`. Tests pass their own. */
  fetch?: typeof fetch;
  /** Milliseconds since the epoch. */
  now?: () => number;
}

// ---------------------------------------------------------------------------
// Values: plain JS <-> Firestore REST "Value" objects

type FsValue = Record<string, unknown>;

/** Encode one JS value. `undefined` is rejected, as the real driver would. */
export function encodeValue(value: unknown): FsValue {
  if (value === null) return { nullValue: null };
  switch (typeof value) {
    case 'string':
      return { stringValue: value };
    case 'boolean':
      return { booleanValue: value };
    case 'number':
      return Number.isSafeInteger(value)
        ? { integerValue: String(value) }
        : { doubleValue: value };
    case 'object': {
      if (value instanceof Date) return { timestampValue: value.toISOString() };
      if (Array.isArray(value)) {
        return { arrayValue: { values: value.map(encodeValue) } };
      }
      return { mapValue: { fields: encodeFields(value as Record<string, unknown>) } };
    }
    default:
      throw new Error(`Firestore cannot store a ${typeof value} value`);
  }
}

export function encodeFields(data: Record<string, unknown>): Record<string, FsValue> {
  const fields: Record<string, FsValue> = {};
  for (const [key, value] of Object.entries(data)) {
    // Same as `ignoreUndefinedProperties: true` on the real driver.
    if (value !== undefined) fields[key] = encodeValue(value);
  }
  return fields;
}

export function decodeValue(value: FsValue): unknown {
  if ('nullValue' in value) return null;
  if ('stringValue' in value) return value['stringValue'];
  if ('booleanValue' in value) return value['booleanValue'];
  if ('integerValue' in value) return Number(value['integerValue']);
  if ('doubleValue' in value) return value['doubleValue'];
  if ('timestampValue' in value) return new Date(String(value['timestampValue']));
  if ('arrayValue' in value) {
    const values = (value['arrayValue'] as { values?: FsValue[] }).values ?? [];
    return values.map(decodeValue);
  }
  if ('mapValue' in value) {
    return decodeFields((value['mapValue'] as { fields?: Record<string, FsValue> }).fields);
  }
  throw new Error('Firestore returned a value type this client does not read');
}

export function decodeFields(fields: Record<string, FsValue> | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(fields ?? {})) out[key] = decodeValue(value);
  return out;
}

// ---------------------------------------------------------------------------
// Access tokens

function base64url(bytes: Uint8Array | string): string {
  const data = typeof bytes === 'string' ? new TextEncoder().encode(bytes) : bytes;
  let text = '';
  for (const byte of data) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const body = pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');
  const raw = atob(body);
  const der = new Uint8Array(new ArrayBuffer(raw.length));
  for (let i = 0; i < raw.length; i += 1) der[i] = raw.charCodeAt(i);
  return der;
}

interface ServiceKey {
  client_email: string;
  private_key: string;
}

function parseKey(json: string): ServiceKey {
  try {
    const parsed = JSON.parse(json) as Partial<ServiceKey>;
    if (typeof parsed.client_email !== 'string' || typeof parsed.private_key !== 'string') {
      throw new Error('missing fields');
    }
    return { client_email: parsed.client_email, private_key: parsed.private_key };
  } catch {
    throw new Error(
      'SETHUCMS_FIRESTORE_CREDENTIALS_JSON must be a Google service-account key (JSON with client_email and private_key)',
    );
  }
}

type TokenSource = () => Promise<string>;

function tokenSource(settings: FirestoreSettings, deps: Required<RestDeps>): TokenSource {
  if (settings.emulatorHost) return async () => 'owner';
  const key = settings.credentialsJson ? parseKey(settings.credentialsJson) : undefined;
  let cached: { token: string; expiresAt: number } | undefined;
  let pending: Promise<string> | undefined;

  const fetchToken = async (): Promise<{ token: string; ttl: number }> => {
    if (key) {
      const now = Math.floor(deps.now() / 1000);
      const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
      const claims = base64url(
        JSON.stringify({ iss: key.client_email, scope: SCOPE, aud: TOKEN_URL, iat: now, exp: now + 3600 }),
      );
      const signingKey = await crypto.subtle.importKey(
        'pkcs8',
        pemToDer(key.private_key),
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['sign'],
      );
      const signature = await crypto.subtle.sign(
        'RSASSA-PKCS1-v1_5',
        signingKey,
        new TextEncoder().encode(`${header}.${claims}`),
      );
      const res = await deps.fetch(TOKEN_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: `${header}.${claims}.${base64url(new Uint8Array(signature))}`,
        }),
      });
      if (!res.ok) throw new Error(`Google sign-in for Firestore failed (HTTP ${res.status})`);
      const body = (await res.json()) as { access_token?: string; expires_in?: number };
      if (!body.access_token) throw new Error('Google sign-in for Firestore returned no token');
      return { token: body.access_token, ttl: body.expires_in ?? 3600 };
    }
    const res = await deps.fetch(METADATA_URL, { headers: { 'Metadata-Flavor': 'Google' } });
    if (!res.ok) {
      throw new Error(
        'No Firestore credentials: set SETHUCMS_FIRESTORE_CREDENTIALS_JSON, or run on Google Cloud',
      );
    }
    const body = (await res.json()) as { access_token?: string; expires_in?: number };
    if (!body.access_token) throw new Error('The Google metadata server returned no token');
    return { token: body.access_token, ttl: body.expires_in ?? 300 };
  };

  return async () => {
    // Refresh a minute early so a request never carries an expiring token.
    if (cached && cached.expiresAt - 60_000 > deps.now()) return cached.token;
    pending ??= fetchToken()
      .then(({ token, ttl }) => {
        cached = { token, expiresAt: deps.now() + ttl * 1000 };
        return token;
      })
      .finally(() => {
        pending = undefined;
      });
    return pending;
  };
}

// ---------------------------------------------------------------------------
// The client

class RestError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(`Firestore request failed (HTTP ${status}${code ? ` ${code}` : ''})`);
  }
}

interface RestRef extends FsDocRef {
  readonly collection: string;
}

type Write =
  | { update: { name: string; fields: Record<string, FsValue> } }
  | { delete: string };

/** Open Firestore over REST. Same result type as `openFirestore`. */
export function openFirestoreRest(settings: FirestoreSettings, deps: RestDeps = {}): FirestoreLike {
  const resolved: Required<RestDeps> = {
    fetch: deps.fetch ?? ((input, init) => fetch(input, init)),
    now: deps.now ?? Date.now,
  };
  const origin = settings.emulatorHost
    ? `http://${settings.emulatorHost}`
    : 'https://firestore.googleapis.com';
  const root = `projects/${settings.projectId}/databases/(default)/documents`;
  const base = `${origin}/v1/${root}`;
  const getToken = tokenSource(settings, resolved);

  const call = async (method: 'GET' | 'POST', url: string, body?: unknown): Promise<any> => {
    const res = await resolved.fetch(url, {
      method,
      headers: {
        Authorization: `Bearer ${await getToken()}`,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (res.status === 404 && method === 'GET') return undefined;
    if (!res.ok) {
      let code = '';
      try {
        code = String(((await res.json()) as { error?: { status?: string } }).error?.status ?? '');
      } catch {
        // No readable body: the HTTP status is enough.
      }
      throw new RestError(res.status, code);
    }
    return res.json();
  };

  const docName = (collection: string, id: string): string => {
    if (id === '' || id === '.' || id === '..' || id.includes('/')) {
      throw new Error(`invalid document id: ${id}`);
    }
    return `${root}/${collection}/${id}`;
  };

  const snapshot = (id: string, data: Record<string, unknown> | undefined): FsSnapshot => ({
    id,
    exists: data !== undefined,
    data: () => (data === undefined ? undefined : structuredClone(data)),
  });

  const fromDocument = (doc: { name: string; fields?: Record<string, FsValue> }): FsSnapshot =>
    snapshot(doc.name.slice(doc.name.lastIndexOf('/') + 1), decodeFields(doc.fields));

  const writeOf = (ref: FsDocRef, data: unknown): Write => {
    const r = ref as RestRef;
    return { update: { name: docName(r.collection, r.id), fields: encodeFields(data as Record<string, unknown>) } };
  };
  const deleteOf = (ref: FsDocRef): Write => {
    const r = ref as RestRef;
    return { delete: docName(r.collection, r.id) };
  };

  const commit = (writes: Write[], transaction?: string): Promise<unknown> =>
    call('POST', `${origin}/v1/projects/${settings.projectId}/databases/(default)/documents:commit`, {
      writes,
      ...(transaction ? { transaction } : {}),
    });

  const ref = (collection: string, id: string): RestRef => {
    docName(collection, id); // rejects an invalid id now, not at the first call
    return {
      id,
      collection,
      get: async () => {
        const doc = await call(
          'GET',
          `${origin}/v1/${root}/${encodeURIComponent(collection)}/${encodeURIComponent(id)}`,
        );
        return doc === undefined ? snapshot(id, undefined) : fromDocument(doc);
      },
      set: (data) => commit([writeOf(ref(collection, id), data)]),
      delete: () => commit([deleteOf(ref(collection, id))]),
    };
  };

  const query = (
    collection: string,
    field: string,
    max: number | undefined,
    after: string | undefined,
  ): FsQuery => ({
    orderBy: (by, dir = 'asc') => {
      if (dir !== 'asc') throw new Error('Firestore descending scans are not used by the gateway');
      return query(collection, by, max, after);
    },
    limit: (count) => query(collection, field, count, after),
    startAfter: (snap) => {
      if (field !== '__name__') {
        throw new Error('startAfter is supported only when ordering by document id');
      }
      return query(collection, field, max, snap.id);
    },
    get: async (): Promise<FsQuerySnapshot> => {
      const structuredQuery = {
        from: [{ collectionId: collection }],
        orderBy: [{ field: { fieldPath: field }, direction: 'ASCENDING' }],
        ...(max === undefined ? {} : { limit: max }),
        ...(after === undefined
          ? {}
          : { startAt: { values: [{ referenceValue: `${root}/${collection}/${after}` }], before: false } }),
      };
      const rows = (await call(
        'POST',
        `${origin}/v1/projects/${settings.projectId}/databases/(default)/documents:runQuery`,
        { structuredQuery },
      )) as Array<{ document?: { name: string; fields?: Record<string, FsValue> } }>;
      return { docs: rows.filter((row) => row.document).map((row) => fromDocument(row.document!)) };
    },
  });

  const collection = (name: string): FsCollection => ({
    ...query(name, '__name__', undefined, undefined),
    doc: (id: string) => ref(name, id),
  });

  const batch = (): FsBatch => {
    const writes: Write[] = [];
    const self: FsBatch = {
      set: (target, data) => {
        writes.push(writeOf(target, data));
        return self;
      },
      delete: (target) => {
        writes.push(deleteOf(target));
        return self;
      },
      commit: () => commit(writes),
    };
    return self;
  };

  const runTransaction = async <T>(work: (tx: FsTransaction) => Promise<T>): Promise<T> => {
    const dbUrl = `${origin}/v1/projects/${settings.projectId}/databases/(default)/documents`;
    for (let attempt = 1; ; attempt += 1) {
      const { transaction } = (await call('POST', `${dbUrl}:beginTransaction`, {
        options: { readWrite: {} },
      })) as { transaction: string };
      const writes: Write[] = [];
      const tx: FsTransaction = {
        get: async (target) => {
          const r = target as RestRef;
          const name = docName(r.collection, r.id);
          const rows = (await call('POST', `${dbUrl}:batchGet`, {
            documents: [name],
            transaction,
          })) as Array<{ found?: { name: string; fields?: Record<string, FsValue> } }>;
          const found = rows.find((row) => row.found)?.found;
          return found ? fromDocument(found) : snapshot(r.id, undefined);
        },
        set: (target, data) => {
          writes.push(writeOf(target, data));
          return tx;
        },
        delete: (target) => {
          writes.push(deleteOf(target));
          return tx;
        },
      };
      let result: T;
      try {
        result = await work(tx);
      } catch (error) {
        await call('POST', `${dbUrl}:rollback`, { transaction }).catch(() => undefined);
        throw error;
      }
      try {
        await commit(writes, transaction);
        return result;
      } catch (error) {
        // Another writer got there first: run the whole callback again.
        const retry = error instanceof RestError && error.status === 409 && attempt < MAX_TRANSACTION_ATTEMPTS;
        if (!retry) throw error;
      }
    }
  };

  return { collection, batch, runTransaction };
}
