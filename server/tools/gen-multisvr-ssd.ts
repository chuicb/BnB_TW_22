import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { createDefaultConfig, validatePort, validatePublicIpv4 } from "../src/config.ts";
import { buildDefaultMultisvrSsdBytes, parseMultisvrSsdBytes } from "../src/crypto/multisvr-builder.ts";

const args = process.argv.slice(2);
// Keep the legacy tool-only variable as an alias; explicit arguments win.
const rawPort = args[1] ?? process.env.BNB_LOGIN_TCP_PORT;
if (rawPort !== undefined && !/^\d+$/.test(rawPort)) throw new Error("port must be an integer");
const config = createDefaultConfig({
  ...(args[0] === undefined ? {} : { publicIp: args[0] }),
  ...(rawPort === undefined ? {} : { gatewayTcpPort: Number(rawPort) }),
  gatewayUdpPort: 0, // The generator only needs a TCP endpoint.
}, { BNB_PUBLIC_IP: process.env.BNB_PUBLIC_IP, BNB_GATEWAY_PORT: process.env.BNB_GATEWAY_PORT });
const ip = validatePublicIpv4(config.publicIp);
const port = validatePort(config.gatewayTcpPort, "port");
const outPath = resolve(args[2] ?? process.env.BNB_MULTISVR_OUTPUT_PATH ?? resolve(import.meta.dir, "..", "..", "multisvr.ssd"));

const ssdBytes = buildDefaultMultisvrSsdBytes(ip, port);

writeFileSync(outPath, ssdBytes);
const parsed = parseMultisvrSsdBytes(ssdBytes);
console.log(
  `[gen-multisvr-ssd] Generated ${outPath} (${ssdBytes.length} bytes) -> ${JSON.stringify(parsed)}`,
);
