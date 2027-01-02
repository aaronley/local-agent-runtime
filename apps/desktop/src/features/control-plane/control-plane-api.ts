import { isTauri } from "@tauri-apps/api/core";
import { desktopApi } from "../../lib/desktop-api";
import type {
  ControlPlaneGoalDetail,
  ControlPlaneOverview,
  ControlPlaneTaskDetail,
} from "../../models/controlPlane";

export type ControlPlaneRuntimeOptions = {
  baseUrl: string;
  /** Runtime-console credential only. Never pass the LocalOperatorSession token here. */
  runtimeToken: string;
  fetchImpl?: typeof fetch;
};

export type ControlPlaneFetchOptions = {
  limit?: number;
  cursor?: string;
  signal?: AbortSignal;
};

export class ControlPlaneHttpError extends Error {
  readonly status: number;

  constructor(status: number, message?: string) {
    super(message ?? `control_plane_http_${status}`);
    this.name = "ControlPlaneHttpError";
    this.status = status;
  }
}

export type ControlPlaneEventStatus = "connecting" | "live" | "reconnecting" | "error" | "closed";

export type ParsedSseFrame = {
  event: string;
  id: string | null;
  data: string;
};

export type ControlPlaneSseEvent = {
  event: string;
  id: string | null;
  data: unknown;
};

export type ControlPlaneSseOptions = ControlPlaneRuntimeOptions & {
  lastEventId?: string | null;
  signal: AbortSignal;
  onEvent?: (event: ControlPlaneSseEvent) => void;
  onLagged?: () => void;
  onCursor?: (cursor: string) => void;
  onStatus?: (status: ControlPlaneEventStatus) => void;
  onHeartbeat?: () => void;
};

function baseUrlOf(options: ControlPlaneRuntimeOptions): string {
  return options.baseUrl.replace(/\/+$/, "");
}

async function getJson<T>(
  options: ControlPlaneRuntimeOptions,
  path: string,
  signal?: AbortSignal,
): Promise<T> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const runtimeToken = options.runtimeToken.trim();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (runtimeToken) headers.Authorization = `Bearer ${runtimeToken}`;
  const response = await fetchImpl(`${baseUrlOf(options)}${path}`, {
    method: "GET",
    headers,
    credentials: "same-origin",
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw new ControlPlaneHttpError(response.status);
  return (await response.json()) as T;
}

export function fetchControlPlaneOverview(
  options: ControlPlaneRuntimeOptions,
  fetchOptions: ControlPlaneFetchOptions = {},
): Promise<ControlPlaneOverview> {
  if (isTauri()) {
    const request: import("../../models/workspace").WorkspaceRequest = {
      kind: "control_plane_overview",
      ...(fetchOptions.limit === undefined ? {} : { limit: fetchOptions.limit }),
      ...(fetchOptions.cursor ? { cursor: fetchOptions.cursor } : {}),
    };
    return desktopApi.workspaceQuery(request) as Promise<ControlPlaneOverview>;
  }
  const params = new URLSearchParams();
  params.set("limit", String(fetchOptions.limit ?? 50));
  if (fetchOptions.cursor) params.set("cursor", fetchOptions.cursor);
  return getJson<ControlPlaneOverview>(
    options,
    `/api/runtime-console/control-plane/overview?${params.toString()}`,
    fetchOptions.signal,
  );
}

export function fetchControlPlaneGoal(
  options: ControlPlaneRuntimeOptions,
  goalId: string,
  signal?: AbortSignal,
): Promise<ControlPlaneGoalDetail> {
  if (isTauri()) {
    return desktopApi.workspaceQuery({ kind: "control_plane_goal", goal_id: goalId }) as Promise<ControlPlaneGoalDetail>;
  }
  return getJson<ControlPlaneGoalDetail>(
    options,
    `/api/runtime-console/control-plane/goals/${encodeURIComponent(goalId)}`,
    signal,
  );
}

export function fetchControlPlaneTask(
  options: ControlPlaneRuntimeOptions,
  taskId: string,
  signal?: AbortSignal,
): Promise<ControlPlaneTaskDetail> {
  if (isTauri()) {
    return desktopApi.workspaceQuery({ kind: "control_plane_task", task_id: taskId }) as Promise<ControlPlaneTaskDetail>;
  }
  return getJson<ControlPlaneTaskDetail>(
    options,
    `/api/runtime-console/control-plane/tasks/${encodeURIComponent(taskId)}`,
    signal,
  );
}

export function parseSSEStream(handlers: {
  onEvent: (frame: ParsedSseFrame) => void;
  onHeartbeat?: () => void;
}): { push: (chunk: string) => void; flush: () => void } {
  let buffer = "";
  let eventName = "";
  let dataLines: string[] = [];
  let eventId: string | null = null;

  const dispatch = () => {
    if (dataLines.length === 0) {
      eventName = "";
      eventId = null;
      return;
    }
    const frame: ParsedSseFrame = {
      event: eventName || "message",
      id: eventId,
      data: dataLines.join("\n"),
    };
    eventName = "";
    dataLines = [];
    eventId = null;
    handlers.onEvent(frame);
  };

  const consumeLine = (line: string) => {
    if (line === "") {
      dispatch();
      return;
    }
    if (line.startsWith(":")) {
      handlers.onHeartbeat?.();
      return;
    }
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") eventName = value;
    else if (field === "data") dataLines.push(value);
    else if (field === "id") eventId = value;
  };

  return {
    push(chunk: string) {
      buffer += chunk;
      for (;;) {
        const newlineIndex = buffer.indexOf("\n");
        const carriageIndex = buffer.indexOf("\r");
        let lineIndex = -1;
        let terminatorLength = 0;
        if (carriageIndex !== -1 && (newlineIndex === -1 || carriageIndex < newlineIndex)) {
          // A trailing CR may be the first half of a CRLF split across chunks.
          if (carriageIndex === buffer.length - 1) break;
          lineIndex = carriageIndex;
          terminatorLength = buffer[carriageIndex + 1] === "\n" ? 2 : 1;
        } else if (newlineIndex !== -1) {
          lineIndex = newlineIndex;
          terminatorLength = 1;
        }
        if (lineIndex === -1) break;
        const line = buffer.slice(0, lineIndex);
        buffer = buffer.slice(lineIndex + terminatorLength);
        consumeLine(line);
      }
    },
    flush() {
      if (buffer.endsWith("\r")) {
        consumeLine(buffer.slice(0, -1));
        buffer = "";
      } else if (buffer.length > 0) {
        consumeLine(buffer);
        buffer = "";
      }
      dispatch();
    },
  };
}

export async function subscribeControlPlaneEvents(options: ControlPlaneSseOptions): Promise<void> {
  const { signal } = options;
  const fetchImpl = options.fetchImpl ?? fetch;
  const runtimeToken = options.runtimeToken.trim();
  // Cursor replay uses the Last-Event-ID header only; credentials never enter URLs.
  const url = `${baseUrlOf(options)}/api/runtime-console/events`;
  const headers: Record<string, string> = { Accept: "text/event-stream" };
  if (runtimeToken) headers.Authorization = `Bearer ${runtimeToken}`;
  if (options.lastEventId) headers["Last-Event-ID"] = options.lastEventId;
  if (signal.aborted) {
    options.onStatus?.("closed");
    return;
  }
  options.onStatus?.("connecting");
  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: "GET",
      headers,
      credentials: "same-origin",
      cache: "no-store",
      signal,
    });
  } catch (error) {
    if (signal.aborted) {
      options.onStatus?.("closed");
      return;
    }
    options.onStatus?.("error");
    throw error;
  }
  if (!response.ok) {
    options.onStatus?.("error");
    throw new ControlPlaneHttpError(response.status);
  }
  if (!response.body) {
    options.onStatus?.("error");
    throw new Error("control_plane_events_stream_unavailable");
  }
  options.onStatus?.("live");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const cancelReader = () => {
    void reader.cancel().catch(() => {});
  };
  signal.addEventListener("abort", cancelReader, { once: true });
  if (signal.aborted) cancelReader();
  const parser = parseSSEStream({
    onHeartbeat: () => options.onHeartbeat?.(),
    onEvent: (frame) => {
      if (frame.id) options.onCursor?.(frame.id);
      let data: unknown = frame.data;
      try {
        data = JSON.parse(frame.data);
      } catch {
        // Keep bounded raw text when a frame is not JSON.
      }
      if (frame.event === "lagged") options.onLagged?.();
      options.onEvent?.({ event: frame.event, id: frame.id, data });
    },
  });
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done || signal.aborted) break;
      if (value) parser.push(decoder.decode(value, { stream: true }));
    }
    if (!signal.aborted) {
      parser.push(decoder.decode());
      parser.flush();
    }
  } finally {
    signal.removeEventListener("abort", cancelReader);
    try {
      reader.releaseLock();
    } catch {
      // The reader may already be released after cancellation.
    }
    if (signal.aborted) options.onStatus?.("closed");
  }
}
