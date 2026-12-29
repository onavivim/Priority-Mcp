import { afterEach, describe, expect, it } from 'vitest';
import type { ODataSource } from '../src/authz/priority-directory.js';
import { syncPriorityDirectory } from '../src/authz/priority-sync.js';
import { AuthzStore } from '../src/authz/store.js';

const open: AuthzStore[] = [];

afterEach(() => {
  for (const store of open.splice(0)) store.close();
});

function countingSource(): { source: ODataSource; reads: () => number; release: () => void } {
  let reads = 0;
  let release = () => {};
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  return {
    reads: () => reads,
    release: () => release(),
    source: {
      async get(path: string) {
        if (path === '') {
          reads += 1;
          await gate;
        }
        return { status: 404, body: null };
      },
    },
  };
}

describe('Priority sync single flight', () => {
  it('shares one Priority read between concurrent syncs on the same store', async () => {
    const store = new AuthzStore(':memory:');
    open.push(store);
    const { source, reads, release } = countingSource();
    const first = syncPriorityDirectory(store, source);
    const second = syncPriorityDirectory(store, source);
    expect(second).toBe(first);
    release();
    const [a, b] = await Promise.all([first, second]);
    expect(b).toBe(a);
    expect(reads()).toBe(1);
  });

  it('starts a new read once the previous sync finished, even a failed one', async () => {
    const store = new AuthzStore(':memory:');
    open.push(store);
    const failing: ODataSource = {
      async get() {
        throw new Error('down');
      },
    };
    await syncPriorityDirectory(store, failing);
    const { source, reads, release } = countingSource();
    release();
    await syncPriorityDirectory(store, source);
    await syncPriorityDirectory(store, source);
    expect(reads()).toBe(2);
  });

  it('does not share a sync across stores', async () => {
    const one = new AuthzStore(':memory:');
    const two = new AuthzStore(':memory:');
    open.push(one, two);
    const { source, reads, release } = countingSource();
    const first = syncPriorityDirectory(one, source);
    const second = syncPriorityDirectory(two, source);
    expect(second).not.toBe(first);
    release();
    await Promise.all([first, second]);
    expect(reads()).toBe(2);
  });
});
