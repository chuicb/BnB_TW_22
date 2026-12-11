/**
 * Run the shipped 701-scenario corpus against the TS relay, emitting a trace document.
 *
 * The TS half of the "differential: 0/701" figure. It lived only in scratch directories
 * until §139.54, so the audit's most-quoted number could not be re-derived from a clean
 * checkout. Pairs with `tools/run_oracle_corpus.py`; compare with `tools/diff_udp_traces.py`.
 *
 * Usage:
 *   bun tools/run_ts_corpus.ts --out /tmp/ts.json
 *   python3 tools/diff_udp_traces.py /tmp/oracle.json /tmp/ts.json --quiet
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MtudpRelay,
  type Endpoint,
  type RelayMember,
  type RelayRoom,
} from '../ts/src/server/mtudp.ts';
import { udpDecodeDatagram, udpEncodeFrame } from '../ts/src/wire/udp.ts';

const REPO = dirname(dirname(fileURLToPath(import.meta.url)));
const DEFAULT_CORPUS = join(REPO, 'ts', 'test', 'corpus', 'udp-corpus.json');

interface ScenarioSpec {
  members: Array<[number, number, string]>;
  steps: Array<{ from: [string, number]; frames: string[] }>;
}

function run(spec: ScenarioSpec) {
  const members = new Map<number, RelayMember>();
  const sess: Record<string, RelayMember> = {};
  for (const [uid, slot, ip] of spec.members) {
    const m: RelayMember = {
      uid, slot, peerIp: ip, udpAddr: null, udpTimeouts: 0, udpFallback: false,
    };
    members.set(slot, m);
    sess[String(slot)] = m;
  }
  const room: RelayRoom = { roomNo: 0, get started() { return true; }, members };
  const sent: Array<[string, number]> = [];
  const payloads: string[] = [];
  const positions: Record<string, number[]> = {};
  const relay = new MtudpRelay({
    relayRooms: () => [room],
    sendUdp: (to: Endpoint, datagram: Uint8Array) => {
      sent.push([to.ip, to.port]);
      for (const f of udpDecodeDatagram(datagram)) payloads.push(Buffer.from(f).toString('hex'));
    },
    onPosition: (_r: RelayRoom, slot: number, px: number, py: number) => {
      positions[String(slot)] = [px, py];
    },
  });

  const trace: Array<Record<string, unknown>> = [];
  for (const step of spec.steps) {
    sent.length = 0;
    payloads.length = 0;
    for (const frameHex of step.frames) {
      relay.receive(
        udpEncodeFrame(Uint8Array.from(Buffer.from(frameHex, 'hex'))),
        { ip: step.from[0], port: step.from[1] } as Endpoint,
      );
    }
    // `relay.caches` carries `pending` and `last` -- the running cache state the
    // differential compares step by step.
    trace.push({ sends: sent.map((s) => [...s]), payloads: [...payloads], ...relay.caches });
  }

  const bound: Record<string, unknown> = {};
  for (const k of Object.keys(sess).sort()) {
    const a = sess[k]!.udpAddr;
    bound[k] = a === null ? null : [a.ip, a.port];
  }
  return { trace, bound, positions };
}

const argv = process.argv.slice(2);
const outIdx = argv.indexOf('--out');
const outPath = outIdx >= 0 && argv[outIdx + 1] ? argv[outIdx + 1]! : '/tmp/ts_corpus.json';
const corpusIdx = argv.indexOf('--corpus');
const corpusPath =
  corpusIdx >= 0 && argv[corpusIdx + 1] ? argv[corpusIdx + 1]! : DEFAULT_CORPUS;

const doc = JSON.parse(readFileSync(corpusPath, 'utf8'));
const corpus: Record<string, ScenarioSpec> = doc.scenarios ?? doc;

const out: Record<string, unknown> = {};
for (const name of Object.keys(corpus)) out[name] = run(corpus[name]!);

writeFileSync(outPath, JSON.stringify(out));
console.error(`wrote ${outPath} (${Object.keys(out).length} scenarios)`);
