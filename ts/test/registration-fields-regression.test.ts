import { afterEach, expect, test } from 'bun:test';
import { BnbServer } from '../src/server/bnb-server.ts';
import { PacketReader, PacketWriter } from '../src/wire/packet.ts';
import { Client, stageAandB } from './harness.ts';

let server: BnbServer | undefined;
let client: Client | undefined;
afterEach(() => { client?.end(); client = undefined; server?.stop(); server = undefined; });

for (const leg of ['login', 'channel'] as const) {
  for (const op of [4, 12] as const) {
    test(`${leg} registration ${op} never uses a later field as the account`, async () => {
      const logs: string[] = [];
      server = new BnbServer({ host: '127.0.0.1', loginPort: 0, channelPort: 0,
        redirectIp: '127.0.0.1', log: line => logs.push(line) });
      const ports = await server.start();
      client = leg === 'login' ? await stageAandB(ports.loginPort) : await Client.connect(ports.channelPort);
      if (leg === 'channel') await client.next(0, true);
      const send = (values: string[]) => {
        const packet = new PacketWriter(op, 2);
        if (op === 12) packet.u8(1);
        for (const value of values) packet.string(value);
        if (op === 12) packet.u32(0).u32(0); else packet.u8(0);
        client!.send(packet);
      };
      for (const first of ['', '   ']) {
        for (let field = 1; field < 5; field++) {
          const fields = [first, '', '', '', ''];
          fields[field] = `PrivateField${field}`;
          send(fields);
          expect(new PacketReader((await client.until(6, 3000)).pkt.payload, 3).u8()).toBe(2);
          expect(server.accountStore.get(fields[field]!)).toBeNull();
        }
      }
      expect(server.database.query<{n: number}, []>('SELECT count(*) AS n FROM accounts').get()!.n).toBe(0);
      expect(logs.join('\n')).not.toContain('PrivateField');
      const truncated = new PacketWriter(op, 2);
      if (op === 12) truncated.u8(1);
      truncated.string('truncatedAccount').u16(5).raw(new Uint8Array([120]));
      client.send(truncated);
      expect(new PacketReader((await client.until(6, 3000)).pkt.payload, 3).u8()).toBe(2);
      expect(server.accountStore.get('truncatedAccount')).toBeNull();
      send(['actualAccount', 'PrivateField1', '', '', '']);
      expect(new PacketReader((await client.until(6, 3000)).pkt.payload, 3).u8()).toBe(0);
      expect(server.accountStore.get('actualAccount')?.nick).toBe('actualAccount');
      expect(server.accountStore.get('PrivateField1')).toBeNull();
      expect(logs.join('\n')).not.toContain('PrivateField');
    });
  }
}
