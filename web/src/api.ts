export type RequestFn = (path: string) => Promise<unknown>;

export function createApi(token: string, base = ""): RequestFn {
  return async (path: string): Promise<unknown> => {
    const response = await fetch(`${base}${path}`, {
      headers: { Authorization: `Bearer ${token}` },
      credentials: "omit",
    });
    if (!response.ok) {
      let detail = `http_${response.status}`;
      try {
        const body = (await response.json()) as { detail?: string };
        if (body.detail) detail = body.detail;
      } catch {
        // Keep the bounded HTTP status when the error body is not JSON.
      }
      throw new Error(detail);
    }
    return response.json();
  };
}

export interface StreamCallbacks {
  onEvent: (payload: Record<string, unknown>) => void;
  onStatus: (status: "connecting" | "connected" | "reconnecting" | "closed") => void;
}

/** Fetch-based SSE reader with bounded reconnect; the token stays in the Authorization header. */
export function subscribeEvents(
  token: string,
  callbacks: StreamCallbacks,
  signal: AbortSignal,
  base = ""
): () => void {
  let retry = 0;
  let stopped = false;
  const controller = new AbortController();

  const stop = () => {
    stopped = true;
    controller.abort();
  };
  signal.addEventListener("abort", stop, { once: true });

  const loop = async () => {
    while (!stopped && !signal.aborted) {
      callbacks.onStatus(retry === 0 ? "connecting" : "reconnecting");
      try {
        const response = await fetch(`${base}/api/v1/events?limit=25`, {
          headers: { Authorization: `Bearer ${token}`, Accept: "text/event-stream" },
          signal: controller.signal,
          credentials: "omit",
        });
        if (!response.ok || !response.body) throw new Error(`http_${response.status}`);
        callbacks.onStatus("connected");
        retry = 0;
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (!stopped) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";
          for (const frame of frames) {
            const dataLine = frame.split("\n").find((line) => line.startsWith("data: "));
            if (!dataLine) continue;
            try {
              callbacks.onEvent(JSON.parse(dataLine.slice(6)) as Record<string, unknown>);
            } catch {
              // Ignore malformed SSE frames; never log or expose payloads.
            }
          }
        }
      } catch {
        if (stopped) break;
      }
      if (stopped) break;
      retry += 1;
      if (retry > 5) {
        callbacks.onStatus("closed");
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, Math.min(1000 * 2 ** (retry - 1), 8000)));
    }
  };
  void loop();
  return stop;
}
