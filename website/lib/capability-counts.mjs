// Server-side only. The CLI emits these counts from its actual dispatch table and registry.
import snapshot from "../public/capabilities.json" with { type: "json" };

function readCounts(pattern) {
  const matches = snapshot.capabilities.implemented.filter((item) => pattern.test(item));
  if (matches.length !== 1) throw Error("Expected exactly one capability matching " + pattern);
  return matches[0].match(pattern).slice(1).map(Number);
}

const [domains, verbs] = readCounts(/^unified_fss_cli_grammar:(\d+)_domains_(\d+)_verbs_canonical_handles$/);
const [native, delegated, hybrid] = readCounts(/^unified_fss_backends:(\d+)_in_process_(\d+)_delegated_(\d+)_hybrid$/);
const [implemented, registered] = readCounts(/^graph_algorithms_implemented_unqualified:(\d+)_of_(\d+)$/);
if (native + delegated + hybrid !== verbs || implemented > registered ||
    snapshot.capabilities.status !== "reference_implementation_unqualified" || snapshot.capabilities.qualified.length) {
  throw Error("Review website claims against the CLI inventory before exporting");
}

export const counts = { domains, verbs, native, delegated, hybrid, implemented, registered };
export const graphStatus = `${implemented} of ${registered} registered graph algorithms are marked implemented. Release qualification is pending.`;
