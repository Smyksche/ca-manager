import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, errorMessage, formatDate, type ApplyResult, type CA, type CAConfig, type CASettings } from "../api";
import { useAuth } from "../auth";
import { isUp } from "../components/ca";
import { Alert, Button, Card, Checkbox, EmptyState, Loading, Modal, Section, Segmented, Select, TextInput, cx, table } from "../components/ui";
import { caConfigKey, caDetailKey, casKey } from "./CAsPage";

type Mode = "settings" | "json" | "history";

interface ApplyResponse {
  result: ApplyResult;
  ca: CA;
  config: CAConfig;
}

type Message = { tone: "error" | "success" | "info"; text: ReactNode } | null;

function resultMessage(r: ApplyResult, running: boolean, restart: boolean): Message {
  if (r.rolledBack) {
    return {
      tone: "error",
      text: (
        <>
          The CA did not start with the new configuration: {r.startError}
          <br />
          The previous configuration was restored and the CA was restarted with it. The faulty version is in the history.
        </>
      ),
    };
  }
  if (r.startError) return { tone: "error", text: r.startError };
  if (!r.changed && !r.restarted) return { tone: "info", text: "No changes." };
  if (r.restarted) return { tone: "success", text: "Saved and restarted." };
  if (running && !restart) return { tone: "info", text: "Saved. The changes take effect on the next restart." };
  return { tone: "success", text: "Saved." };
}

export default function CAConfigTab({ ca }: { ca: CA }) {
  const { user } = useAuth();
  const canEdit = user?.role === "admin" && !ca.archivedAt && !ca.move;
  const qc = useQueryClient();
  const [mode, setMode] = useState<Mode>("settings");
  const [msg, setMsg] = useState<Message>(null);
  const [jsonDraft, setJsonDraft] = useState<string | null>(null);

  const cfg = useQuery({
    queryKey: caConfigKey(ca.id),
    queryFn: () => api.get<CAConfig>(`/cas/${ca.id}/config`),
  });

  // After a restart, the “take effect on the next restart” notice is outdated.
  useEffect(() => {
    if (!ca.configPending) setMsg((m) => (m?.tone === "info" ? null : m));
  }, [ca.configPending]);

  function onApplied(res: ApplyResponse, restart: boolean) {
    qc.setQueryData(caDetailKey(ca.id), res.ca);
    qc.setQueryData(caConfigKey(ca.id), res.config);
    void qc.invalidateQueries({ queryKey: casKey, exact: false, refetchType: "none" });
    setMsg(resultMessage(res.result, isUp(ca.status), restart));
    if (!res.result.rolledBack) setJsonDraft(null);
  }

  function onError(err: unknown) {
    if (err instanceof ApiError && err.status === 409) {
      setMsg({
        tone: "error",
        text: (
          <>
            {err.message}{" "}
            <button type="button" className="font-medium underline" onClick={() => void cfg.refetch()}>
              Reload
            </button>
          </>
        ),
      });
      return;
    }
    setMsg({ tone: "error", text: errorMessage(err) });
  }

  if (cfg.isPending) return <Loading />;
  if (cfg.isError) return <Alert>{errorMessage(cfg.error)}</Alert>;
  const c = cfg.data;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Segmented
          label="View"
          value={mode}
          onChange={(key) => {
            setMode(key);
            setMsg(null);
          }}
          items={[
            ["settings", "Settings"],
            ["json", "JSON"],
            ["history", `History (${c.history.length})`],
          ]}
        />
        <span className="font-mono text-xs text-fg-subtle">Version {c.version}</span>
      </div>

      {msg && <Alert tone={msg.tone}>{msg.text}</Alert>}
      {c.parseError && <Alert>The current ca.json is invalid: {c.parseError}</Alert>}

      {mode === "settings" &&
        (c.settings ? (
          <SettingsForm
            key={c.version}
            ca={ca}
            config={c}
            settings={c.settings}
            canEdit={canEdit}
            onApplied={onApplied}
            onError={onError}
            onStart={() => setMsg(null)}
          />
        ) : (
          <Alert tone="info">Please fix ca.json in the JSON editor.</Alert>
        ))}
      {mode === "json" && (
        <JsonEditor
          ca={ca}
          config={c}
          draft={jsonDraft ?? c.raw}
          setDraft={setJsonDraft}
          canEdit={canEdit}
          onApplied={onApplied}
          onError={onError}
          setMsg={setMsg}
        />
      )}
      {mode === "history" && (
        <History
          ca={ca}
          config={c}
          canEdit={canEdit}
          onLoad={(raw) => {
            setJsonDraft(raw);
            setMode("json");
            setMsg({ tone: "info", text: "The older version was loaded into the editor. Save to apply it." });
          }}
        />
      )}
    </div>
  );
}

// ---- Form --------------------------------------------------------------------

function RestartToggle({ ca, value, onChange }: { ca: CA; value: boolean; onChange: (v: boolean) => void }) {
  if (!isUp(ca.status)) {
    return <span className="text-sm text-fg-subtle">The CA is stopped; changes take effect on the next start.</span>;
  }
  return <Checkbox label="Restart after saving" checked={value} onChange={(e) => onChange(e.target.checked)} />;
}

const durationHint = "Go duration, e.g. 5m, 24h, 720h";

function SettingsForm({
  ca,
  config,
  settings,
  canEdit,
  onApplied,
  onError,
  onStart,
}: {
  ca: CA;
  config: CAConfig;
  settings: CASettings;
  canEdit: boolean;
  onApplied: (r: ApplyResponse, restart: boolean) => void;
  onError: (e: unknown) => void;
  onStart: () => void;
}) {
  const [s, setS] = useState<CASettings>(settings);
  const [dns, setDns] = useState(settings.dnsNames.join(", "));
  const [restart, setRestart] = useState(true);
  const set = <K extends keyof CASettings>(k: K, v: CASettings[K]) => setS((p) => ({ ...p, [k]: v }));

  const save = useMutation({
    mutationFn: () =>
      api.put<ApplyResponse>(`/cas/${ca.id}/config/settings`, {
        version: config.version,
        restart,
        settings: {
          ...s,
          port: Number(s.port),
          dnsNames: dns
            .split(/[\s,;]+/)
            .map((x) => x.trim())
            .filter(Boolean),
        },
      }),
    onMutate: onStart,
    onSuccess: (r) => onApplied(r, restart),
    onError,
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    save.mutate();
  }

  return (
    <form onSubmit={submit}>
      <Card className="p-5">
        <fieldset disabled={!canEdit || save.isPending} className="contents">
          <Section title="Network" description="The first DNS name forms the CA URL. The CA's TLS certificate is issued to match at startup.">
            <TextInput label="DNS names and IP addresses" required value={dns} onChange={(e) => setDns(e.target.value)} hint="Separate with commas." />
            <TextInput label="Port" type="number" min={1024} max={65535} required value={s.port} onChange={(e) => set("port", Number(e.target.value))} />
          </Section>

          <Section title="Certificate lifetimes" description="Defaults for all provisioners. Provisioners can set their own values.">
            <div className="grid gap-4 sm:grid-cols-3">
              <TextInput label="Minimum" value={s.minCertDuration} onChange={(e) => set("minCertDuration", e.target.value)} placeholder="5m" />
              <TextInput label="Default" value={s.defaultCertDuration} onChange={(e) => set("defaultCertDuration", e.target.value)} placeholder="24h" />
              <TextInput label="Maximum" value={s.maxCertDuration} onChange={(e) => set("maxCertDuration", e.target.value)} placeholder="24h" />
            </div>
            <p className="-mt-2 text-xs text-fg-subtle">{durationHint}. Empty = default (minimum 5m, otherwise 24h).</p>
            <TextInput
              label="Backdating"
              value={s.backdate}
              onChange={(e) => set("backdate", e.target.value)}
              placeholder="1m"
              hint="The start of validity is moved back by this duration to compensate for clock differences."
            />
            <Checkbox label="Disable renewal" description="Certificates cannot be renewed via /renew." checked={s.disableRenewal} onChange={(e) => set("disableRenewal", e.target.checked)} />
            <Checkbox
              label="Allow renewal after expiry"
              description="Expired certificates may still be renewed (e.g. after being offline for a long time)."
              checked={s.allowRenewalAfterExpiry}
              onChange={(e) => set("allowRenewalAfterExpiry", e.target.checked)}
            />
          </Section>

          <Section title="Revocation list (CRL)" description="Publishes revoked certificates at the CA's /crl endpoint.">
            <Checkbox label="Enable CRL" checked={s.crlEnabled} onChange={(e) => set("crlEnabled", e.target.checked)} />
            {s.crlEnabled && (
              <>
                <Checkbox
                  label="Regenerate on every revocation"
                  checked={s.crlGenerateOnRevoke}
                  onChange={(e) => set("crlGenerateOnRevoke", e.target.checked)}
                />
                <div className="grid gap-4 sm:grid-cols-2">
                  <TextInput label="CRL validity" value={s.crlCacheDuration} onChange={(e) => set("crlCacheDuration", e.target.value)} placeholder="24h" hint={durationHint} />
                  <TextInput
                    label="Renew every"
                    value={s.crlRenewPeriod}
                    onChange={(e) => set("crlRenewPeriod", e.target.value)}
                    placeholder="16h"
                    hint="At most the validity."
                  />
                </div>
              </>
            )}
          </Section>

          <Section title="Technical">
            <div className="grid gap-4 sm:grid-cols-2">
              <Select label="Log format" value={s.logFormat} onChange={(e) => set("logFormat", e.target.value as CASettings["logFormat"])}>
                <option value="text">Text</option>
                <option value="json">JSON</option>
              </Select>
              <Select label="Minimum TLS version" value={s.tlsMinVersion} onChange={(e) => set("tlsMinVersion", e.target.value as CASettings["tlsMinVersion"])}>
                <option value="1.2">TLS 1.2</option>
                <option value="1.3">TLS 1.3</option>
              </Select>
            </div>
          </Section>
        </fieldset>
      </Card>
      {canEdit && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-4">
          <RestartToggle ca={ca} value={restart} onChange={setRestart} />
          <div className="flex gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={save.isPending}
              onClick={() => {
                setS(settings);
                setDns(settings.dnsNames.join(", "));
              }}
            >
              Reset
            </Button>
            <Button type="submit" loading={save.isPending}>
              {save.isPending && restart && isUp(ca.status) ? "Save and restart …" : "Save"}
            </Button>
          </div>
        </div>
      )}
    </form>
  );
}

// ---- JSON editor -------------------------------------------------------------

function JsonEditor({
  ca,
  config,
  draft,
  setDraft,
  canEdit,
  onApplied,
  onError,
  setMsg,
}: {
  ca: CA;
  config: CAConfig;
  draft: string;
  setDraft: (v: string | null) => void;
  canEdit: boolean;
  onApplied: (r: ApplyResponse, restart: boolean) => void;
  onError: (e: unknown) => void;
  setMsg: (m: Message) => void;
}) {
  const [restart, setRestart] = useState(true);
  const dirty = draft !== config.raw;

  const validate = useMutation({
    mutationFn: () => api.post<{ ok: boolean }>(`/cas/${ca.id}/config/validate`, { raw: draft }),
    onMutate: () => setMsg(null),
    onSuccess: () => setMsg({ tone: "success", text: "The configuration is valid." }),
    onError,
  });
  const save = useMutation({
    mutationFn: () => api.put<ApplyResponse>(`/cas/${ca.id}/config/raw`, { version: config.version, raw: draft, restart }),
    onMutate: () => setMsg(null),
    onSuccess: (r) => onApplied(r, restart),
    onError,
  });

  // The Tab key inserts indentation instead of moving the focus.
  function onKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key !== "Tab" || e.shiftKey) return;
    e.preventDefault();
    const t = e.currentTarget;
    const { selectionStart: a, selectionEnd: b } = t;
    const next = draft.slice(0, a) + "\t" + draft.slice(b);
    setDraft(next);
    requestAnimationFrame(() => {
      t.selectionStart = t.selectionEnd = a + 1;
    });
  }

  const lines = draft.split("\n").length;

  return (
    <div className="space-y-4">
      <Alert tone="info">
        Paths to certificates, keys and the database as well as remote management are controlled by CA Manager and must not be changed.
        Provisioners are stored in the CA database.
      </Alert>
      <Card className="overflow-hidden">
        <div className="flex items-center justify-between border-b border-line bg-subtle/50 px-4 py-2 text-xs text-fg-subtle">
          <span className="font-mono">config/ca.json</span>
          <span>
            {lines} lines{dirty && " · modified"}
          </span>
        </div>
        <textarea
          aria-label="ca.json"
          value={draft}
          readOnly={!canEdit}
          spellCheck={false}
          onKeyDown={onKeyDown}
          onChange={(e) => setDraft(e.target.value)}
          className="block min-h-[60vh] w-full resize-y bg-surface px-4 py-3 font-mono text-xs leading-relaxed text-fg [tab-size:4] focus:outline-none"
        />
      </Card>
      {canEdit && (
        <div className="flex flex-wrap items-center justify-between gap-4">
          <RestartToggle ca={ca} value={restart} onChange={setRestart} />
          <div className="flex gap-2">
            <Button type="button" variant="secondary" disabled={!dirty || save.isPending} onClick={() => setDraft(null)}>
              Discard
            </Button>
            <Button type="button" variant="secondary" loading={validate.isPending} onClick={() => validate.mutate()}>
              Validate
            </Button>
            <Button type="button" disabled={!dirty} loading={save.isPending} onClick={() => save.mutate()}>
              Save
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

// ---- History -----------------------------------------------------------------

function History({ ca, config, canEdit, onLoad }: { ca: CA; config: CAConfig; canEdit: boolean; onLoad: (raw: string) => void }) {
  const [viewId, setViewId] = useState<string | null>(null);
  const version = useQuery({
    queryKey: [...caConfigKey(ca.id), "history", viewId],
    queryFn: () => api.get<{ raw: string; version: string }>(`/cas/${ca.id}/config/history/${viewId}`),
    enabled: viewId !== null,
  });
  useEffect(() => {
    if (!config.history.some((h) => h.id === viewId)) setViewId(null);
  }, [config.history, viewId]);

  if (config.history.length === 0) {
    return (
      <Card>
        <EmptyState title="No previous versions yet">
          On every change, the previous ca.json is kept here (the last 20).
        </EmptyState>
      </Card>
    );
  }

  return (
    <>
      <Card className="relative overflow-hidden">
        <table className={table.table}>
          <thead className={table.thead}>
            <tr>
              <th className={table.th}>Replaced on</th>
              <th className={table.th}>Version</th>
              <th className={cx(table.th, "text-right")}>
                <span className="sr-only">Action</span>
              </th>
            </tr>
          </thead>
          <tbody className={table.tbody}>
            {config.history.map((h) => (
              <tr key={h.id} className={cx(table.tr, "text-fg-muted")}>
                <td className={cx(table.td, "tabular whitespace-nowrap")}>{formatDate(h.createdAt, true)}</td>
                <td className={cx(table.td, "font-mono text-xs")}>{h.version}</td>
                <td className={cx(table.td, "text-right")}>
                  <Button size="sm" variant="secondary" onClick={() => setViewId(h.id)}>
                    View
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <Modal
        open={viewId !== null}
        wide
        title="Previous version"
        onClose={() => setViewId(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setViewId(null)}>
              Close
            </Button>
            {canEdit && (
              <Button
                disabled={!version.data}
                onClick={() => {
                  if (version.data) onLoad(version.data.raw);
                  setViewId(null);
                }}
              >
                Load into editor
              </Button>
            )}
          </>
        }
      >
        {version.isPending ? (
          <Loading />
        ) : version.isError ? (
          <Alert>{errorMessage(version.error)}</Alert>
        ) : (
          <pre className="max-h-[50vh] overflow-auto rounded-md border border-line bg-subtle p-3 font-mono text-xs text-fg">{version.data.raw}</pre>
        )}
      </Modal>
    </>
  );
}
