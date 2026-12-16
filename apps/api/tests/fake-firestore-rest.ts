/**
 * A small in-memory stand-in for the Firestore REST API (the endpoints that
 * store/firestore-rest.ts calls). It keeps documents in Firestore's typed
 * format, checks transactions the way Firestore does (a commit is refused with
 * 409 ABORTED if a document the transaction read has changed), and never sees
 * the client's own encoder, so a bug in the client cannot hide.
 */
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

type Fields = Record<string, any>;
interface Doc {
  fields: Fields;
  version: number;
}

export class FakeFirestoreRest {
  readonly collections = new Map<string, Map<string, Doc>>();
  /** Every request path, to check what the client sent. */
  readonly requests: string[] = [];
  /** Requests whose Authorization header was not the expected one. */
  badAuth = 0;
  /** Make the next N transaction commits fail with 409 ABORTED. */
  abortCommits = 0;
  private version = 0;
  private txs = new Map<string, Map<string, number>>();
  private txCount = 0;
  private server: Server | undefined;
  host = '';

  constructor(
    private readonly project: string,
    private readonly expectedToken = 'owner',
  ) {}

  async start(port = 0): Promise<void> {
    this.server = createServer((req, res) => void this.handle(req, res));
    await new Promise<void>((resolve) => this.server!.listen(port, '127.0.0.1', resolve));
    this.host = `127.0.0.1:${(this.server!.address() as AddressInfo).port}`;
  }

  async stop(): Promise<void> {
    await new Promise<void>((resolve) => this.server?.close(() => resolve()));
  }

  private table(name: string): Map<string, Doc> {
    let t = this.collections.get(name);
    if (!t) this.collections.set(name, (t = new Map()));
    return t;
  }

  private root = (): string => `projects/${this.project}/databases/(default)/documents`;

  private split(name: string): [string, string] {
    const rest = name.slice(this.root().length + 1);
    const i = rest.indexOf('/');
    return [rest.slice(0, i), decodeURIComponent(rest.slice(i + 1))];
  }

  private async handle(req: IncomingMessage, res: import('node:http').ServerResponse): Promise<void> {
    const url = (req.url ?? '').split('?')[0]!;
    this.requests.push(`${req.method} ${url}`);
    if (req.headers.authorization !== `Bearer ${this.expectedToken}`) this.badAuth += 1;
    let text = '';
    for await (const chunk of req) text += chunk;
    const body = text ? JSON.parse(text) : {};
    const send = (code: number, value: unknown): void => {
      res.writeHead(code, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(value));
    };
    const prefix = `/v1/${this.root()}`;
    if (!url.startsWith(prefix)) return send(404, { error: { status: 'NOT_FOUND' } });
    const tail = url.slice(prefix.length);

    if (req.method === 'GET') {
      const [coll, id] = tail.slice(1).split('/').map(decodeURIComponent) as [string, string];
      const doc = this.collections.get(coll)?.get(id);
      return doc
        ? send(200, { name: `${this.root()}/${coll}/${encodeURIComponent(id)}`, fields: doc.fields })
        : send(404, { error: { status: 'NOT_FOUND' } });
    }
    if (tail === ':beginTransaction') {
      const id = `tx${(this.txCount += 1)}`;
      this.txs.set(id, new Map());
      return send(200, { transaction: id });
    }
    if (tail === ':rollback') {
      this.txs.delete(body.transaction);
      return send(200, {});
    }
    if (tail === ':batchGet') {
      const reads = this.txs.get(body.transaction);
      const out = (body.documents as string[]).map((name) => {
        const [coll, id] = this.split(name);
        const doc = this.collections.get(coll)?.get(id);
        reads?.set(name, doc?.version ?? 0);
        return doc ? { found: { name, fields: doc.fields } } : { missing: name };
      });
      return send(200, out);
    }
    if (tail === ':commit') {
      if (body.transaction) {
        const reads = this.txs.get(body.transaction);
        this.txs.delete(body.transaction);
        const stale = [...(reads ?? [])].some(([name, v]) => {
          const [coll, id] = this.split(name);
          return (this.collections.get(coll)?.get(id)?.version ?? 0) !== v;
        });
        if (stale || this.abortCommits > 0) {
          if (this.abortCommits > 0) this.abortCommits -= 1;
          return send(409, { error: { status: 'ABORTED' } });
        }
      }
      for (const write of body.writes as any[]) {
        if (write.update) {
          const [coll, id] = this.split(write.update.name);
          this.table(coll).set(id, { fields: write.update.fields ?? {}, version: (this.version += 1) });
        } else {
          const [coll, id] = this.split(write.delete);
          this.table(coll).delete(id);
          this.version += 1;
        }
      }
      return send(200, { writeResults: [] });
    }
    if (tail === ':runQuery') {
      const q = body.structuredQuery;
      const coll = q.from[0].collectionId as string;
      const field = q.orderBy[0].field.fieldPath as string;
      const key = (id: string, doc: Doc): string => {
        if (field === '__name__') return id;
        const v = doc.fields[field];
        return String(v?.integerValue ?? v?.stringValue ?? '');
      };
      let rows = [...(this.collections.get(coll) ?? new Map<string, Doc>())].sort((a, b) =>
        key(a[0], a[1]) < key(b[0], b[1]) ? -1 : key(a[0], a[1]) > key(b[0], b[1]) ? 1 : 0,
      );
      if (q.startAt) {
        const [, afterId] = this.split(q.startAt.values[0].referenceValue);
        const cut = rows.findIndex(([id]) => id === afterId);
        rows = cut >= 0 ? rows.slice(cut + 1) : rows;
      }
      if (q.limit) rows = rows.slice(0, q.limit);
      return send(
        200,
        rows.length === 0
          ? [{ readTime: 'x' }]
          : rows.map(([id, doc]) => ({
              document: { name: `${this.root()}/${coll}/${encodeURIComponent(id)}`, fields: doc.fields },
            })),
      );
    }
    return send(400, { error: { status: 'INVALID_ARGUMENT' } });
  }
}
