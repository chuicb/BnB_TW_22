import { TW_CONSTANTS } from "../config.ts";
import { getCatalogOpcode, getCatalogSubcommands, isOpcodeNamespace, opcodeCatalog } from "../protocol/catalog.ts";
import {
  CA_EXE_C2S_OPCODES, CA_EXE_S2C_OPCODES, C2S_KEY_HIGHLIGHTS,
  MTUDP_OPCODE_CATALOG, NOOP_ACK_S2C_OPCODES, OPT_IN_MODAL_S2C_OPCODES,
  SERVER_COMPAT_C2S_OPCODES, getProtocolCoverageSummary,
} from "../protocol/opcodes.ts";
import type { CorsHeaders } from "./context.ts";

/** Catalog-only HTTP routes. Null means another route may handle the request. */
export function handleProtocolRequest(req: Request, url: URL, corsHeaders: CorsHeaders): Response | null {
  if (url.pathname === "/api/protocol/catalog" && req.method === "GET") {
    return Response.json(opcodeCatalog, { headers: corsHeaders });
  }

  if (url.pathname === "/api/protocol/lookup" && req.method === "GET") {
    const namespace = url.searchParams.get("namespace") ?? "";
    const rawOpcode = url.searchParams.get("opcode") ?? "";
    if (!isOpcodeNamespace(namespace) || !/^(?:0|[1-9][0-9]{0,4})$/.test(rawOpcode) || Number(rawOpcode) > 0xffff) {
      return Response.json({ ok: false, error: "Invalid namespace or opcode" }, { status: 400, headers: corsHeaders });
    }
    const opcode = Number(rawOpcode);
    const entry = getCatalogOpcode(namespace, opcode);
    if (!entry) return Response.json({ ok: false, error: "Opcode not in catalog" }, { status: 404, headers: corsHeaders });
    const subcommands = namespace === "C2S" || namespace === "S2C"
      ? getCatalogSubcommands(namespace, opcode) : [];
    return Response.json({ ok: true, namespace, entry, subcommands }, { headers: corsHeaders });
  }

  if (url.pathname === "/api/protocol") {
    const coverage = getProtocolCoverageSummary();
    return Response.json(
      {
        ok: true,
        version: TW_CONSTANTS.CLIENT_VERSION,
        // Legacy coverage/implemented fields are derived from catalog sizes, not runtime verification.
        coverageVerification: "catalog-only",
        coverage,
        c2s: {
          clientTotal: CA_EXE_C2S_OPCODES.length,
          clientImplemented: [...CA_EXE_C2S_OPCODES].sort((a, b) => a - b),
          serverCompatExtras: [...SERVER_COMPAT_C2S_OPCODES].sort((a, b) => a - b),
          totalHandled:
            CA_EXE_C2S_OPCODES.length + SERVER_COMPAT_C2S_OPCODES.length,
          keyHighlights: C2S_KEY_HIGHLIGHTS,
        },
        s2c: {
          clientTotal: CA_EXE_S2C_OPCODES.length,
          implemented: [...CA_EXE_S2C_OPCODES].sort((a, b) => a - b),
          optInModal: [...OPT_IN_MODAL_S2C_OPCODES],
          noopAck: [...NOOP_ACK_S2C_OPCODES],
        },
        mtudp: {
          total: MTUDP_OPCODE_CATALOG.length,
          implemented: [...MTUDP_OPCODE_CATALOG],
        },
      },
      { headers: corsHeaders },
    );
  }

  return null;
}
