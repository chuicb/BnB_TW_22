import { expect, test } from 'bun:test';
import * as net from 'node:net';
import { createHash } from 'node:crypto';
import { TcpServer } from '../src/server/tcp.ts';
import type { Session } from '../src/server/session.ts';

function within<T>(promise: Promise<T>, ms = 5000): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  return Promise.race([promise, new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('TCP test timed out')), ms);
  })]).finally(() => clearTimeout(timer));
}

test('locally aborted paused TCP session frees its slot while peer keeps write half open', async () => {
  let serverSession: Session | undefined;
  let closes = 0;
  let open!: () => void; let closed!: () => void;
  const opened = new Promise<void>(r => { open = r; });
  const closedPromise = new Promise<void>(r => { closed = r; });
  const srv = new TcpServer({ port: 0, hostname: '127.0.0.1', role: 'login', dispatcher: {
    onOpen(s) { serverSession = s; open(); }, onClose() { closes++; closed(); }, dispatch() {},
  } });
  srv.start();
  const client = net.createConnection({ host: '127.0.0.1', port: srv.port, allowHalfOpen: true });
  client.on('error', () => {});
  try {
    await within(opened);
    expect(srv.sessionCount).toBe(1);
    (serverSession as unknown as { socket: { pause(): void } }).socket.pause();
    serverSession!.close();
    await within(closedPromise);
    expect(srv.sessionCount).toBe(0);
    expect(closes).toBe(1);
  } finally { client.destroy(); srv.stop(); }
});

test('real TCP drain sends a last short-write backlog in order without any later writes', async () => {
  const size = 128 * 1024;
  const chunks = Array.from({ length: 48 }, (_, i) => Buffer.alloc(size, i));
  const expectedHash = createHash('sha256');
  for (const chunk of chunks) expectedHash.update(chunk);
  let serverSession: Session | undefined;
  let opened!: () => void;
  const ready = new Promise<void>(r => { opened = r; });
  const srv = new TcpServer({ port: 0, hostname: '127.0.0.1', role: 'login', dispatcher: {
    onOpen(s) {
      serverSession = s;
      for (const chunk of chunks) if (!s.write(chunk)) throw new Error('unexpected send failure');
      opened();
    }, dispatch() {},
  } });
  srv.start();
  const client = net.createConnection({ host: '127.0.0.1', port: srv.port });
  client.on('error', () => {});
  client.pause();
  try {
    await within(ready);
    // Demonstrates a real partial write, not just a controlled-sink simulation.
    expect(serverSession!.writeBacklogBytes).toBeGreaterThan(0);
    const gotHash = createHash('sha256'); let received = 0;
    const complete = new Promise<void>((resolve, reject) => {
      client.on('data', (chunk: Buffer) => {
        gotHash.update(chunk); received += chunk.length;
        if (received === size * chunks.length) resolve();
        else if (received > size * chunks.length) reject(new Error('extra TCP bytes'));
      });
      client.once('error', reject);
    });
    client.resume();
    await within(complete, 15000);
    expect(gotHash.digest('hex')).toBe(expectedHash.digest('hex'));
    expect(serverSession!.writeBacklogBytes).toBe(0);
  } finally { client.destroy(); srv.stop(); }
}, 20000);
