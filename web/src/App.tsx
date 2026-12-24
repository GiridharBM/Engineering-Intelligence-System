import { useCallback, useEffect, useMemo, useState } from "react";
import { createApi, subscribeEvents, type RequestFn } from "./api";

const VIEWS = [
  "Overview",
  "Projects",
  "Sessions",
  "Approvals",
  "Findings",
  "Knowledge",
  "Skills",
  "Runs",
  "Settings",
] as const;
type View = (typeof VIEWS)[number];

const ROUTES: Record<View, string | null> = {
  Overview: "/api/v1/meta",
  Projects: "/api/v1/meta",
  Sessions: "/api/v1/sessions",
  Approvals: "/api/v1/approvals",
  Findings: null,
  Knowledge: null,
  Skills: "/api/v1/skills/pointers",
  Runs: "/api/v1/verifications",
  Settings: null,
};

interface StatusState {
  loading: boolean;
  error: string | null;
}

function LoadingOrError({ status }: { status: StatusState }) {
  if (status.loading) return <p role="status">Loading metadata…</p>;
  if (status.error) return <p role="alert">Request failed: {status.error}</p>;
  return null;
}

function Empty({ message }: { message: string }) {
  return <p className="empty">{message}</p>;
}

function KeyValue({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data);
  if (entries.length === 0) return <Empty message="No metadata recorded." />;
  return (
    <dl className="pairs">
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>{key}</dt>
          <dd>{typeof value === "object" ? JSON.stringify(value) : String(value ?? "none")}</dd>
        </div>
      ))}
    </dl>
  );
}

function JsonList({ items }: { items: Record<string, unknown>[] }) {
  if (items.length === 0) return <Empty message="No records yet." />;
  return (
    <ul className="records">
      {items.map((item, index) => (
        <li key={String(item.run_id ?? item.id ?? item.approval_id ?? item.name ?? index)}>
          <KeyValue data={item} />
        </li>
      ))}
    </ul>
  );
}

export function App({ apiFactory = createApi }: { apiFactory?: typeof createApi }) {
  const [token, setToken] = useState("");
  const [tokenDraft, setTokenDraft] = useState("");
  const [view, setView] = useState<View>("Overview");
  const [status, setStatus] = useState<StatusState>({ loading: false, error: null });
  const [data, setData] = useState<Record<string, unknown>[]>([]);
  const [meta, setMeta] = useState<Record<string, unknown> | null>(null);
  const [detail, setDetail] = useState<Record<string, unknown> | null>(null);
  const [runId, setRunId] = useState("");
  const [streamStatus, setStreamStatus] = useState("idle");
  const [lastEvent, setLastEvent] = useState<Record<string, unknown> | null>(null);

  const api = useMemo<RequestFn | null>(() => (token ? apiFactory(token) : null), [apiFactory, token]);

  const load = useCallback(async () => {
    if (!api) return;
    const route = ROUTES[view];
    if (!route) {
      setData([]);
      setMeta(null);
      setStatus({ loading: false, error: null });
      return;
    }
    setStatus({ loading: true, error: null });
    try {
      const result = await api(route);
      if (view === "Overview" || view === "Projects") {
        setMeta(result as Record<string, unknown>);
        setData([]);
      } else if (Array.isArray(result)) {
        setData(result as Record<string, unknown>[]);
      } else if (result && typeof result === "object") {
        const obj = result as Record<string, unknown>;
        setData(
          Array.isArray(obj.runs)
            ? (obj.runs as Record<string, unknown>[])
            : Array.isArray(obj.items)
              ? (obj.items as Record<string, unknown>[])
              : Array.isArray(obj.approvals)
                ? (obj.approvals as Record<string, unknown>[])
                : Array.isArray(obj.packages)
                  ? (obj.packages as Record<string, unknown>[])
                  : Array.isArray(obj.sessions)
                    ? (obj.sessions as Record<string, unknown>[])
                    : []
        );
      }
      setStatus({ loading: false, error: null });
    } catch (error) {
      setStatus({ loading: false, error: error instanceof Error ? error.message : "request_failed" });
    }
  }, [api, view]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!token || !api) return;
    const controller = new AbortController();
    const stop = subscribeEvents(
      token,
      {
        onEvent: setLastEvent,
        onStatus: setStreamStatus,
      },
      controller.signal
    );
    return () => {
      stop();
      controller.abort();
    };
  }, [token, api]);

  const lookup = async () => {
    if (!api || !/^vrun_[0-9a-f]{32}$/.test(runId)) {
      setStatus({ loading: false, error: "invalid_run_id" });
      return;
    }
    setStatus({ loading: true, error: null });
    try {
      if (view === "Findings") {
        setData((await api(`/api/v1/findings?run_id=${runId}`)) as { findings: Record<string, unknown>[] }["findings"]);
      } else {
        setDetail((await api(`/api/v1/verifications/${runId}`)) as Record<string, unknown>);
      }
      setStatus({ loading: false, error: null });
    } catch (error) {
      setStatus({ loading: false, error: error instanceof Error ? error.message : "request_failed" });
    }
  };

  return (
    <>
      <a className="skip" href="#main">Skip to content</a>
      <header className="topbar">
        <h1>Engineering Intelligence System</h1>
        <p aria-live="polite">Events: {streamStatus}</p>
      </header>
      <div className="shell">
        <nav aria-label="Dashboard sections">
          <ul>
            {VIEWS.map((item) => (
              <li key={item}>
                <button
                  type="button"
                  aria-current={view === item ? "page" : undefined}
                  className={view === item ? "active" : ""}
                  onClick={() => setView(item)}
                >
                  {item}
                </button>
              </li>
            ))}
          </ul>
        </nav>
        <main id="main">
          <h2>{view}</h2>
          <LoadingOrError status={status} />
          {!token && view !== "Settings" && (
            <Empty message="Enter your local API token in Settings to load metadata." />
          )}
          {token && view === "Overview" && meta && <KeyValue data={meta} />}
          {view === "Settings" && (
            <form
              onSubmit={(event) => {
                event.preventDefault();
                setToken(tokenDraft.trim());
                setView("Overview");
              }}
            >
              <label htmlFor="token">Local API token (memory only)</label>
              <input
                id="token"
                type="password"
                autoComplete="off"
                value={tokenDraft}
                onChange={(event) => setTokenDraft(event.target.value)}
              />
              <button type="submit">Connect</button>
              <p className="hint">Token is held in memory only and sent in the Authorization header.</p>
            </form>
          )}
          {token && (view === "Findings" || view === "Runs") && (
            <form
              onSubmit={(event) => {
                event.preventDefault();
                void lookup();
              }}
            >
              <label htmlFor="run-id">Verification run ID</label>
              <input
                id="run-id"
                value={runId}
                onChange={(event) => setRunId(event.target.value)}
                placeholder="vrun_…"
              />
              <button type="submit">{view === "Findings" ? "Load findings" : "Inspect run"}</button>
            </form>
          )}
          {token && view === "Runs" && detail && <KeyValue data={detail} />}
          {token && view === "Knowledge" && (
            <Empty message="Incident knowledge is local CLI-only; no HTTP read route is exposed." />
          )}
          {token && view !== "Overview" && view !== "Settings" && view !== "Knowledge" && (
            <JsonList items={data} />
          )}
          {lastEvent && (
            <section aria-label="Latest audit event">
              <h3>Latest audit event</h3>
              <KeyValue data={lastEvent} />
            </section>
          )}
        </main>
      </div>
    </>
  );
}
