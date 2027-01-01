import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { createApi, subscribeEvents, type RequestFn } from "./api";
import { listFrom, shortId, text, when, words, type Item } from "./format";
import { Empty, EventBars, Facts, Guard, Icon, State, Timeline } from "./parts";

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

const HEADLINES: Record<View, string> = {
  Overview: "Checking the gate.",
  Projects: "Which folders can it see?",
  Sessions: "What did you ask for?",
  Approvals: "Should this go ahead?",
  Findings: "What did the scan find?",
  Knowledge: "What has it learned?",
  Skills: "What is it trained to do?",
  Runs: "Did the checks really run?",
  Settings: "Unlock the console.",
};

const LEADS: Record<View, string> = {
  Overview: "What EIS may do right now, and what it did last.",
  Projects: "Folders you registered. EIS cannot read anything outside them.",
  Sessions: "Conversations with the system, newest first.",
  Approvals: "Changes an agent proposed. None of them run until you grant them.",
  Findings: "Problems a scanner reported in one verification run.",
  Knowledge: "What EIS learned from past incidents.",
  Skills: "Skill packages that are switched on, pinned to an exact version.",
  Runs: "Each time a scanner was asked to check a project, and what came back.",
  Settings: "Connect this page to the EIS server on your computer.",
};

const ERRORS: Record<string, string> = {
  invalid_run_id: "A run ID starts with vrun_ followed by 32 letters and numbers. Copy it from the Runs page.",
  invalid_project_id: "Use the project ID you registered: letters, numbers, dots, dashes or underscores.",
  project_not_found: "No project with that ID is registered.",
  run_not_found: "That run is not in this database.",
  request_failed: "The EIS server did not answer. Check that it is still running.",
};

const codeOf = (error: unknown) => (error instanceof Error ? error.message : "request_failed");

export function App({ apiFactory = createApi }: { apiFactory?: typeof createApi }) {
  const [token, setToken] = useState("");
  const [tokenDraft, setTokenDraft] = useState("");
  const [view, setView] = useState<View>("Overview");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<Item[] | null>(null);
  const [meta, setMeta] = useState<Item | null>(null);
  const [pending, setPending] = useState<Item[]>([]);
  const [activity, setActivity] = useState<Item[]>([]);
  const [runCount, setRunCount] = useState<number | null>(null);
  const [detail, setDetail] = useState<Item | null>(null);
  const [runId, setRunId] = useState("");
  const [projectId, setProjectId] = useState("");
  const [stream, setStream] = useState("idle");
  const [lastEvent, setLastEvent] = useState<Item | null>(null);

  const api = useMemo<RequestFn | null>(() => (token ? apiFactory(token) : null), [apiFactory, token]);

  const run = useCallback(async (work: () => Promise<void>) => {
    setLoading(true);
    setError(null);
    try {
      await work();
    } catch (caught) {
      setError(codeOf(caught));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setData(null);
    setDetail(null);
    setError(null);
    if (!api) return;
    let current = true;
    const keep = (apply: () => void) => {
      if (current) apply();
    };
    void run(async () => {
      if (view === "Overview" || view === "Projects") {
        // One request at a time: each one may check the local database schema.
        const nextMeta = (await api("/api/v1/meta")) as Item;
        keep(() => setMeta(nextMeta));
        if (view === "Overview") {
          const approvals = listFrom(await api("/api/v1/approvals"), "approvals");
          const timeline = listFrom(await api("/api/v1/timeline?limit=48"), "items");
          const allRuns = listFrom(await api("/api/v1/verifications?limit=100"), "runs");
          keep(() => {
            setPending(approvals);
            setActivity(timeline);
            setRunCount(allRuns.length);
          });
        } else {
          const sessions = listFrom(await api("/api/v1/sessions"), "sessions");
          const runs = listFrom(await api("/api/v1/verifications"), "runs");
          const ids = [...new Set([...sessions, ...runs].map((item) => item.project_id).filter(Boolean))];
          keep(() => setData(ids.map((id) => ({ project_id: id }))));
        }
      } else if (view === "Sessions") {
        const result = listFrom(await api("/api/v1/sessions"), "sessions", "items");
        keep(() => setData(result));
      } else if (view === "Approvals") {
        const result = listFrom(await api("/api/v1/approvals"), "approvals", "items");
        keep(() => {
          setData(result);
          setPending(result);
        });
      } else if (view === "Skills") {
        const result = listFrom(await api("/api/v1/skills/pointers"), "items", "packages");
        keep(() => setData(result));
      } else if (view === "Runs") {
        const result = listFrom(await api("/api/v1/verifications"), "runs");
        keep(() => setData(result));
      }
    });
    return () => {
      current = false;
    };
  }, [api, view, run]);

  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    return subscribeEvents(token, { onEvent: (event) => event.event_type && setLastEvent(event), onStatus: setStream }, controller.signal);
  }, [token]);

  const openRun = (id: string, target: "Runs" | "Findings" = "Runs") => {
    if (!api || !/^vrun_[0-9a-f]{32}$/.test(id)) {
      setError("invalid_run_id");
      return;
    }
    setRunId(id);
    void run(async () => {
      if (target === "Findings") {
        setData(listFrom(await api(`/api/v1/findings?run_id=${id}`), "findings"));
      } else {
        setDetail((await api(`/api/v1/verifications/${id}`)) as Item);
      }
    });
  };

  const openProject = (id: string) => {
    if (!api || !/^[A-Za-z0-9._-]{1,80}$/.test(id)) {
      setError("invalid_project_id");
      return;
    }
    setProjectId(id);
    void run(async () => setDetail((await api(`/api/v1/projects/${encodeURIComponent(id)}`)) as Item));
  };

  const submit = (work: () => void) => (event: FormEvent) => {
    event.preventDefault();
    work();
  };

  const home = view === "Overview" || !token;
  const waiting =
    pending.length === 0
      ? "Nothing is waiting for you."
      : pending.length === 1
        ? "1 change is waiting for you."
        : `${pending.length} changes are waiting for you.`;
  const headline = !token && view !== "Settings" ? "Nothing runs unless you allow it." : view === "Overview" && meta ? waiting : HEADLINES[view];
  const lead =
    !token && view !== "Settings"
      ? "Enter your local API token in Settings to load metadata."
      : view === "Overview" && meta?.policy_default === "deny"
        ? "Default deny is on. Anything you have not allowed is refused."
        : LEADS[view];

  return (
    <>
      <a className="skip" href="#main">Skip to content</a>
      <div className="console">
      <aside className="side">
        <h1>
          <svg viewBox="0 0 32 32" aria-hidden="true">
            <path d="M16 2l12 4.5v9C28 23 23 28 16 30.5 9 28 4 23 4 15.5v-9z" />
            <path className="brand-key" d="M16 11v9M12.5 15.5h7" />
          </svg>
          Engineering Intelligence System
        </h1>
        <nav aria-label="Dashboard sections">
          <ul>
            {VIEWS.map((item) => (
              <li key={item}>
                <button
                  type="button"
                  aria-current={view === item ? "page" : undefined}
                  onClick={() => setView(item)}
                >
                  <Icon name={item} />
                  {item}
                  {item === "Approvals" && pending.length > 0 && (
                    <span className="count" aria-hidden="true">{pending.length}</span>
                  )}
                </button>
              </li>
            ))}
          </ul>
        </nav>
        <p aria-live="polite" className={`link link-${stream}`}>
          {token ? `Live events: ${stream}` : "Not connected"}
        </p>
      </aside>
      <main id="main" tabIndex={-1}>
        <div className={home ? "hero" : "hero hero-small"}>
          <div>
            <h2>{view}</h2>
            <p className="headline">{headline}</p>
            <p className="lead">{lead}</p>
            {!token && view !== "Settings" && (
              <button type="button" className="primary" onClick={() => setView("Settings")}>Enter token</button>
            )}
            {token && view === "Overview" && pending.length > 0 && (
              <button type="button" className="primary" onClick={() => setView("Approvals")}>Review</button>
            )}
          </div>
          {home && <Guard events={token ? activity : []} waiting={token ? pending.length : 0} />}
        </div>
        {loading && <p role="status" className="loading">Loading…</p>}
        {error && (
          <p role="alert">
            <strong>{ERRORS[error] ?? "EIS refused or could not finish this request."}</strong>
            <code>{error}</code>
          </p>
        )}

        {view === "Settings" && (
          <form
            className="connect panel"
            onSubmit={submit(() => {
              setToken(tokenDraft.trim());
              setView("Overview");
            })}
          >
            <label htmlFor="token">Local API token (memory only)</label>
            <input
              id="token"
              name="token"
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={tokenDraft}
              onChange={(event) => setTokenDraft(event.target.value)}
            />
            <button type="submit" className="primary">Connect</button>
            <p className="quiet">
              Run <code>eis api-token</code> in a terminal to see it. This page forgets it when you close the tab.
            </p>
          </form>
        )}

        {token && view === "Overview" && meta && (
          <>
            <Facts
              className="tiles"
              rows={[
                ["Waiting for you", text(pending.length)],
                ["Registered folders", text(meta.project_roots)],
                ["Scanner runs", runCount === null ? "…" : text(runCount)],
                ["Cloud models", meta.allow_cloud ? "Allowed" : "Off"],
                ["Model", meta.model_configured ? text(meta.model) : "None set"],
                ["Version", text(meta.version)],
              ]}
            />
            {activity.length > 0 ? (
              <div className="split">
                <section className="panel" aria-labelledby="activity">
                  <h3 id="activity">Latest activity</h3>
                  <Timeline items={activity.slice(0, 7)} />
                </section>
                <section className="panel" aria-labelledby="events">
                  <h3 id="events">What was recorded</h3>
                  <p className="quiet">The last {activity.length} events, by type.</p>
                  <EventBars items={activity} />
                </section>
              </div>
            ) : (
              !loading && <Empty title="No activity yet">Sessions, scans and decisions appear here.</Empty>
            )}
          </>
        )}

        {token && view === "Projects" && (
          <>
            <section className="panel projects" aria-label="Registered projects">
            {meta && (
              <p className="tally">
                <strong>{text(meta.project_roots)}</strong> registered {meta.project_roots === 1 ? "folder" : "folders"}
              </p>
            )}
            {data && data.length > 0 && (
              <div className="chips" aria-label="Projects with activity" role="group">
                {data.map((item) => (
                  <button type="button" key={text(item.project_id)} onClick={() => openProject(text(item.project_id))}>
                    {text(item.project_id)}
                  </button>
                ))}
              </div>
            )}
            <form className="lookup" onSubmit={submit(() => openProject(projectId.trim()))}>
              <label htmlFor="project-id">Project ID</label>
              <input id="project-id" name="project-id" autoComplete="off" spellCheck={false} value={projectId}
                onChange={(event) => setProjectId(event.target.value)} />
              <button type="submit">Open project</button>
            </form>
            </section>
            {detail && (
              <Facts
                className="panel"
                rows={[
                  ["Project", text(detail.project_id)],
                  ["Folder", <State key="s" value={detail.root_status} />],
                  ["Settings version", text(detail.settings_version)],
                  ["Excluded paths", text(detail.exclusion_count)],
                  ["Latest scan", detail.current_scan_id ? shortId(detail.current_scan_id) : "Not scanned"],
                  ["Profile", detail.current_profile_id ? shortId(detail.current_profile_id) : "Not built"],
                ]}
              />
            )}
          </>
        )}

        {token && view === "Sessions" && data && (
          data.length === 0 ? <Empty title="No sessions yet">Start one with <code>eis ask</code>.</Empty> : (
            <ul className="rows panel">
              {data.map((item) => (
                <li key={text(item.session_id)}>
                  <p className="row-title">{text(item.title)}</p>
                  <State value={item.status} />
                  <p className="quiet">{text(item.project_id)} · {when(item.updated_at_ms)}</p>
                </li>
              ))}
            </ul>
          )
        )}

        {token && view === "Approvals" && data && (
          data.length === 0 ? (
            <Empty title="Nothing is waiting for you">When an agent wants to change a file, the request stops here.</Empty>
          ) : (
            <ul className="held">
              {data.map((item) => (
                <li key={text(item.approval_id)}>
                  <div>
                    <p className="held-flag">Held until you decide</p>
                    <p className="row-title">{text(item.summary)}</p>
                    <p className="path">{text(item.resource).replace(/^path:/, "")}</p>
                    <Facts
                      rows={[
                        ["Risk", words(item.risk_class)],
                        ["Can be undone", item.reversible ? "Yes" : "No"],
                        ["Backup", words(item.backup_status)],
                        ["Expires", item.expired ? "Expired" : when(item.expires_at_ms)],
                      ]}
                    />
                    <p className="quiet">Read the exact change, then decide, in a terminal:</p>
                    <code className="command">eis approval review {text(item.approval_id)}</code>
                  </div>
                </li>
              ))}
            </ul>
          )
        )}

        {token && (view === "Findings" || view === "Runs") && (
          <form className="lookup panel" onSubmit={submit(() => openRun(runId.trim(), view))}>
            <label htmlFor="run-id">Verification run ID</label>
            <input id="run-id" name="run-id" autoComplete="off" spellCheck={false} value={runId}
              onChange={(event) => setRunId(event.target.value)} placeholder="vrun_…" />
            <button type="submit">{view === "Findings" ? "Load findings" : "Inspect run"}</button>
          </form>
        )}

        {token && view === "Findings" && data && (
          data.length === 0 ? (
            <Empty title="No findings recorded for this run">Check the run itself: a scan that never ran also has none.</Empty>
          ) : (
            <ul className="rows panel">
              {data.map((item) => (
                <li key={text(item.fingerprint)}>
                  <p className="row-title">{text(item.title)}</p>
                  <State value={item.severity} />
                  <p className="quiet path">{text(item.file_path)}{item.line ? `, line ${text(item.line)}` : ""} · {text(item.rule_id)}</p>
                </li>
              ))}
            </ul>
          )
        )}

        {token && view === "Runs" && detail && <RunDetail run={detail} />}
        {token && view === "Runs" && data && (
          data.length === 0 ? <Empty title="No runs yet">Start one with <code>eis verify</code>.</Empty> : (
            <ul className="rows panel">
              {data.map((item) => (
                <li key={text(item.run_id)}>
                  <button type="button" className="row-title" onClick={() => openRun(text(item.run_id))}>
                    {words(item.scanner_id)} on {text(item.project_id)}
                  </button>
                  <State value={item.status} />
                  <p className="quiet">
                    {item.reason_code ? `${words(item.reason_code)} · ` : ""}{when(item.started_at_ms)}
                  </p>
                </li>
              ))}
            </ul>
          )
        )}

        {token && view === "Skills" && data && (
          data.length === 0 ? <Empty title="No skills switched on">Validate and activate one from the command line.</Empty> : (
            <ul className="rows panel">
              {data.map((item) => (
                <li key={text(item.skill_name)}>
                  <p className="row-title">{words(text(item.skill_name).replace(/-/g, " "))}</p>
                  <State value={item.status} />
                  <p className="quiet">Version {text(item.version)} · {shortId(item.package_hash)}</p>
                </li>
              ))}
            </ul>
          )
        )}

        {token && view === "Knowledge" && (
          <Empty title="Kept in the command line">
            Incident knowledge has no web route, so this page cannot show it. Use <code>eis knowledge</code>.
          </Empty>
        )}

        {lastEvent && view !== "Overview" && (
          <section className="ticker panel" aria-label="Latest audit event">
            <p>{words(lastEvent.event_type)}</p>
            <p className="quiet">Audit entry {text(lastEvent.seq)} · {when(lastEvent.occurred_at_ms)}</p>
          </section>
        )}
      </main>
      </div>
    </>
  );
}

function RunDetail({ run }: { run: Item }) {
  const tests = run.test_results as Item | null | undefined;
  const limits = Array.isArray(run.limitations) ? run.limitations : [];
  return (
    <section className="detail panel" aria-label="Run details">
      <h3>{words(run.scanner_id)} on {text(run.project_id)}</h3>
      <Facts
        rows={[
          ["Result", <State key="s" value={run.status} />],
          ["Reason", words(run.reason_code)],
          ["Tests", tests ? `${text(tests.passed)} of ${text(tests.total)} passed` : "No tests ran"],
          ["Output fingerprint", run.output_sha256 ? shortId(run.output_sha256) : "No output"],
        ]}
      />
      {limits.length > 0 && <p className="quiet">Limits: {limits.map((item) => words(item)).join("; ")}</p>}
    </section>
  );
}
