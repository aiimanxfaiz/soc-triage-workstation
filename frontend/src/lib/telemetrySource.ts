import type { SourceKind, SourceStatus } from "@/types/incident";

export type TelemetryMode = "MOCK" | "WAZUH-INDEXER" | "WAZUH-FILE";

export const KIND_TO_MODE: Record<SourceKind, TelemetryMode> = {
  mock: "MOCK",
  indexer: "WAZUH-INDEXER",
  file: "WAZUH-FILE",
};

export interface TelemetryPreset {
  id: string;
  kind: SourceKind;
  mode: TelemetryMode;
  endpoint: string;
  title: string;
}

export const TELEMETRY_PRESETS: TelemetryPreset[] = [
  {
    id: "mock",
    kind: "mock",
    mode: "MOCK",
    endpoint: "deterministic-mock-v1",
    title: "Deterministic Replay Dataset",
  },
  {
    id: "wazuh-indexer",
    kind: "indexer",
    mode: "WAZUH-INDEXER",
    endpoint: "https://localhost:9200",
    title: "Wazuh Indexer: wazuh-alerts-4.x-* via JWT-authenticated manager",
  },
  {
    id: "wazuh-file",
    kind: "file",
    mode: "WAZUH-FILE",
    endpoint: "alerts.json",
    title: "Offline / Streaming alerts.json Replay",
  },
];

export function formatSourceLabel(status?: SourceStatus | null): string {
  if (!status) return "MOCK / deterministic-mock-v1";
  return `${status.label} / ${status.endpoint}`;
}

/**
 * Parse a custom endpoint URL or alerts JSON path into a backend SourceSwitch target.
 */
export function parseCustomSource(
  raw: string
): { kind: SourceKind; endpoint: string } | null {
  const v = raw.trim();
  if (!v) return null;
  if (/^https?:\/\/\S+$/i.test(v)) return { kind: "indexer", endpoint: v };
  if (/\.(nd|l)?json$/i.test(v) || /\.jsonl$/i.test(v)) {
    return { kind: "file", endpoint: v };
  }
  return null;
}
