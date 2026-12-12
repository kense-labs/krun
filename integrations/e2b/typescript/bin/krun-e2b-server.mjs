#!/usr/bin/env node
import { startE2bGateway } from "../src/server.mjs";

function parseArgs(argv) {
  const out = {
    host: process.env.KRUN_E2B_HOST || "127.0.0.1",
    port: Number(process.env.KRUN_E2B_PORT || "49983"),
    apiKey: process.env.E2B_API_KEY || undefined,
    maxSandboxes: Number(process.env.KRUN_E2B_MAX_SANDBOXES || "8"),
    runtimeDir: process.env.KRUN_VM_RUNTIME_DIR || undefined,
    image: process.env.KRUN_VM_IMAGE || undefined,
    sciPack: process.env.KRUN_SCI_PACK || undefined,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") out.help = true;
    else if (a === "--host") out.host = argv[++i];
    else if (a === "--port") out.port = Number(argv[++i]);
    else if (a === "--api-key") out.apiKey = argv[++i];
    else if (a === "--max-sandboxes") out.maxSandboxes = Number(argv[++i]);
    else if (a === "--runtime-dir") out.runtimeDir = argv[++i];
    else if (a === "--image") out.image = argv[++i];
    else if (a === "--sci-pack") out.sciPack = argv[++i];
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
if (args.help) {
  console.log(`krun-e2b-server — Local E2B-compatible HTTP control plane & sandbox gateway

Usage:
  krun-e2b-server [--host 127.0.0.1] [--port 49983] [--api-key <key>] [--max-sandboxes 8]
                  [--runtime-dir <dir>] [--image <rootfs>] [--sci-pack <sci.ext4>]

Environment variables:
  E2B_API_KEY              Control-plane API key (auto-generated if omitted)
  KRUN_E2B_HOST            Bind address (default: 127.0.0.1)
  KRUN_E2B_PORT            Bind port (default: 49983)
  KRUN_E2B_MAX_SANDBOXES   Max concurrent microVMs (default: 8)
  KRUN_VM_RUNTIME_DIR      Path to krun runtime directory
  KRUN_VM_IMAGE            Path to guest rootfs image
  KRUN_SCI_PACK            Optional read-only scientific Python ext4 pack
`);
  process.exit(0);
}

const srv = await startE2bGateway({
  host: args.host,
  port: args.port,
  apiKey: args.apiKey,
  maxSandboxes: args.maxSandboxes,
  defaultCreateOpts: {
    runtimeDir: args.runtimeDir,
    image: args.image,
    sciPack: args.sciPack,
  },
});

const info = srv.address;
console.log(
  JSON.stringify({
    event: "ready",
    url: info.url,
    host: info.host,
    port: info.port,
    maxSandboxes: srv.maxSandboxes,
    apiKey: srv.apiKey,
  }),
);

let shuttingDown = false;
async function shutdown(sig) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.error(`[krun-e2b-server] received ${sig}, draining sandboxes...`);
  await srv.close();
  process.exit(0);
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
