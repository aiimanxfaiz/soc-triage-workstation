import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { upsertIncident } from "@/hooks/useIncidents";
import { demoBackend } from "@/lib/demoBackend";
import { DEMO_MODE } from "@/lib/demoMode";
import type { IncidentSummary, WSFrame } from "@/types/incident";

export function useTriageWebSocket() {
  const queryClient = useQueryClient();
  const [connected, setConnected] = useState(false);
  const [lastMessageAt, setLastMessageAt] = useState<number | null>(null);

  useEffect(() => {
    let disposed = false;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let pingTimer: number | null = null;
    let attempt = 0;
    const detailRefreshTimers = new Map<string, number>();

    const scheduleDetailRefresh = (clusterId: string) => {
      if (detailRefreshTimers.has(clusterId)) return;
      const timer = window.setTimeout(() => {
        detailRefreshTimers.delete(clusterId);
        if (!disposed && queryClient.getQueryData(["incident", clusterId])) {
          queryClient.invalidateQueries({ queryKey: ["incident", clusterId] });
        }
      }, 450);
      detailRefreshTimers.set(clusterId, timer);
    };

    const handleFrame = (frame: WSFrame) => {
      if (disposed) return;
      setLastMessageAt(Date.now());
      switch (frame.type) {
        case "SNAPSHOT":
          queryClient.setQueryData(["incidents"], frame.payload.incidents);
          queryClient.setQueryData(["metrics"], frame.payload.metrics);
          queryClient.setQueryData(["simulation"], frame.payload.simulation);
          break;
        case "INCIDENT_NEW":
        case "INCIDENT_UPDATED": {
          const summary = frame.payload;
          queryClient.setQueryData<IncidentSummary[]>(["incidents"], (prev) =>
            upsertIncident(prev ?? [], summary)
          );
          if (queryClient.getQueryData(["incident", summary.cluster_id])) {
            scheduleDetailRefresh(summary.cluster_id);
          }
          break;
        }
        case "METRICS_UPDATED":
          queryClient.setQueryData(["metrics"], frame.payload);
          break;
        case "SIMULATION_STATUS":
          queryClient.setQueryData(["simulation"], frame.payload);
          break;
        case "SOURCE_UPDATED":
          queryClient.setQueryData(["source"], frame.payload);
          break;
        default:
          break;
      }
    };

    const clearTimers = () => {
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (pingTimer !== null) {
        window.clearInterval(pingTimer);
        pingTimer = null;
      }
      for (const timer of detailRefreshTimers.values()) {
        window.clearTimeout(timer);
      }
      detailRefreshTimers.clear();
    };

    if (DEMO_MODE) {
      setConnected(true);
      const unsubscribe = demoBackend.subscribe(handleFrame);
      return () => {
        disposed = true;
        clearTimers();
        unsubscribe();
      };
    }

    const connect = () => {
      if (disposed) return;
      const protocol = window.location.protocol === "https:" ? "wss" : "ws";
      const wsUrl = `${protocol}://${window.location.host}/ws/triage`;
      socket = new WebSocket(wsUrl);

      socket.onopen = () => {
        if (disposed) {
          socket?.close();
          return;
        }
        attempt = 0;
        setConnected(true);
        pingTimer = window.setInterval(() => {
          if (socket && socket.readyState === WebSocket.OPEN) {
            socket.send("ping");
          }
        }, 25_000);
      };

      socket.onmessage = (event) => {
        if (disposed) return;
        try {
          const frame = JSON.parse(event.data) as WSFrame;
          handleFrame(frame);
        } catch {
          // ignore malformed WS frames
        }
      };

      socket.onclose = () => {
        clearTimers();
        setConnected(false);
        if (disposed) return;
        const backoffMs = Math.min(10_000, 1000 * Math.pow(2, attempt));
        attempt += 1;
        reconnectTimer = window.setTimeout(connect, backoffMs);
      };

      socket.onerror = () => {
        socket?.close();
      };
    };

    connect();

    return () => {
      disposed = true;
      clearTimers();
      if (socket) {
        socket.onopen = null;
        socket.onmessage = null;
        socket.onclose = null;
        socket.onerror = null;
        socket.close();
      }
    };
  }, [queryClient]);

  return { connected, lastMessageAt };
}
