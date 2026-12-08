/**
 * Composition root: one login listener and one channel listener over a shared SQLite
 * database.
 *
 * The two ports must share the ticket table but nothing else -- the login server has no
 * idea which rooms exist, and the channel server never issues keyA or talks to a client
 * before C->S 6. Keeping that boundary explicit is what makes the redirect meaningful:
 * the client's session on :8510 is *finished* once S->C 7 is sent.
 */
import { AccountStore } from '../db/accounts.ts';
import { openDatabase } from '../db/schema.ts';
import { ChannelDispatcher } from './channel.ts';
import type { Ticket } from './channel.ts';
import { LoginDispatcher } from './login.ts';
import type { StageBResources } from './handshake.ts';
import { TcpServer } from './tcp.ts';
import { sendStageA } from './handshake.ts';
import type { Session } from './session.ts';

export interface BnbServerConfig {
  readonly host?: string;
  readonly loginPort: number;
  readonly channelPort: number;
  readonly redirectIp: string;
  readonly databasePaths?: string;
  readonly channels?: readonly { name: string; world: number; capacity: number }[];
  readonly defaultMapId?: number;
  readonly defaultMapName?: string;
  readonly resources?: StageBResources;
  readonly forceResourceSync?: boolean;
  readonly log?: (msg: string) => void;
}

const DEFAULT_CHANNELS = [
  { name: '新手頻道 1', world: 1, capacity: 12 },
  { name: '新手頻道 2', world: 1, capacity: 12 },
  { name: '自由頻道 1', world: 2, capacity: 12 },
  { name: '自由頻道 2', world: 2, capacity: 12 },
] as const;

export class BnbServer {
  private readonly db;
  private readonly accounts: AccountStore;
  private readonly tickets = new Map<string, Ticket>();
  readonly login: TcpServer;
  readonly channel: TcpServer;
  readonly channelDispatcher: ChannelDispatcher;
  private readonly log: (msg: string) => void;
  private readonly loginDispatcher: LoginDispatcher;

  constructor(cfg: BnbServerConfig) {
    this.log = cfg.log ?? (() => {});
    this.db = openDatabase(cfg.databasePaths ?? ':memory:');
    this.accounts = new AccountStore(this.db);
    const channels = cfg.channels ?? DEFAULT_CHANNELS;
    const hostname = cfg.host ?? '0.0.0.0';

    this.loginDispatcher = new LoginDispatcher({
      resources: cfg.resources ?? { payloads: new Map(), versions: new Map() },
      forceResourceSync: cfg.forceResourceSync ?? true,
      redirectIp: cfg.redirectIp,
      // Filled in by start(): binding port 0 lets the OS choose, so the advertised port
      // must be read back from the listener rather than assumed from the config.
      redirectPort: cfg.channelPort,
      channels: channels.map((c) => ({ name: c.name, world: c.world, capacity: c.capacity, population: 0 })),
      log: this.log,
      // Issuing a ticket is the login server's only durable side effect.
      issueTicket: (account, uid, nick, world, channel) => {
        this.tickets.set(ChannelDispatcher.ticketKey(account, uid), {
          account,
          uid,
          nick,
          world,
          channel,
          issuedAt: Date.now(),
        });
      },
      now: () => Date.now(),
      ticketTtlSec: 60,
    });

    this.channelDispatcher = new ChannelDispatcher({
      redirectIp: cfg.redirectIp,
      redirectPort: cfg.channelPort,
      channels,
      defaultMapId: cfg.defaultMapId ?? 0,
      defaultMapName: cfg.defaultMapName ?? '',
      tickets: this.tickets,
      db: this.db,
      log: this.log,
    });

    this.login = new TcpServer({
      port: cfg.loginPort,
      hostname,
      role: 'login',
      dispatcher: this.loginDispatcher,
      log: this.log,
    });
    this.channel = new TcpServer({
      port: cfg.channelPort,
      hostname,
      role: 'channel',
      dispatcher: {
        dispatch: (session, opcode, payload) => this.channelDispatcher.dispatch(session, opcode, payload),
        onOpen: (session: Session) => {
          // Stage A must be sent on the channel socket too; the client repeats the
          // handshake on every connection it opens.
          const keyA = 1 + Math.floor(Math.random() * 255);
          sendStageA(session, keyA);
          this.channelDispatcher.onOpen(session);
        },
        onClose: (session: Session) => this.channelDispatcher.onClose(session),
      },
      log: this.log,
    });
  }

  start(): { loginPort: number; channelPort: number } {
    this.login.start();
    this.channel.start();
    // The channel listener may have been given port 0; S->C 7 must advertise the port the
    // OS actually bound, or the client dials nothing.
    this.loginDispatcher.setRedirectPort(this.channel.port);
    return { loginPort: this.login.port, channelPort: this.channel.port };
  }

  stop(): void {
    this.login.stop();
    this.channel.stop();
    this.db.close();
  }

  /** Currently redeemable tickets, for tests and the /status path. */
  get ticketCount(): number {
    return this.tickets.size;
  }

  get accountStore(): AccountStore {
    return this.accounts;
  }

  get database() {
    return this.db;
  }
}
