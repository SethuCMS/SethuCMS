/** The BigQuery database type is registered, vetted by host, and cannot write. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { builtInAdapters } from '../src/connections/adapters.js';

test('bigquery is registered and always contacts bigquery.googleapis.com', () => {
  const kind = builtInAdapters(undefined, {})['bigquery'];
  assert.ok(kind);
  assert.equal(kind.label, 'BigQuery');
  // Whatever the settings say, the network guard vets Google's API host, never a name from the request.
  assert.equal(kind.networkHost({ host: '10.0.0.1', projectId: 'x' }), 'bigquery.googleapis.com');
  assert.equal(kind.create({}).type, 'bigquery');
  assert.equal(kind.create({}).capabilities().writes, false);
  assert.equal(kind.declareCollections, undefined);
});
