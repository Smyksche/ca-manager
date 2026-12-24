import { useEffect, useState, type ChangeEvent, type FormEvent, type ReactNode } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  certStatusLabel,
  downloadText,
  errorMessage,
  formatDate,
  leafKeyTypes,
  pemToDer,
  revocationReasonLabel,
  revocationReasons,
  saveBlob,
  type CA,
  type CAConfig,
  type CertList,
  type CertStatus,
  type CRLInfo,
  type IssuedCert,
  type IssueResult,
} from "../api";
import { CopyButton, CopyValue } from "../components/ca";
import { Alert, Badge, Button, Card, CardHeader, Checkbox, EmptyState, Loading, Modal, Segmented, Select, TextArea, TextInput, cx, inputClass, table } from "../components/ui";
import { RequireRunning, useCanEdit } from "./CAAdminTabs";
import { caConfigKey, casKey } from "./CAsPage";

const certsKey = (id: string) => [...casKey, "certificates", id] as const;
const crlKey = (id: string) => [...casKey, "crl", id] as const;
const PAGE = 50;

const statusTone: Record<CertStatus, "green" | "gray" | "red"> = { valid: "green", expired: "gray", revoked: "red" };

function sansOf(c: IssuedCert): string[] {
  return [...(c.dnsNames ?? []), ...(c.ipAddresses ?? []), ...(c.emailAddresses ?? []), ...(c.uris ?? [])];
}

function fileBase(c: { commonName: string; serial: string }): string {
  const base = (c.commonName || c.serial).replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "");
  return base || "certificate";
}

/** Expiry of an end-entity certificate; warning color relative to the total lifetime (short lifetimes are normal). */
function CertExpiry({ c }: { c: IssuedCert }) {
  if (c.status !== "valid") return <span className="tabular text-fg-subtle">{formatDate(c.notAfter)}</span>;
  const end = new Date(c.notAfter).getTime();
  const left = end - Date.now();
  const share = left / Math.max(1, end - new Date(c.notBefore).getTime());
  const tone = share < 0.1 ? "text-danger" : share < 0.25 ? "text-warning" : "text-fg-subtle";
  const hours = Math.floor(left / 3_600_000);
  const hint = hours < 48 ? `${hours} h left` : `${Math.floor(hours / 24)} days left`;
  return (
    <span className="tabular text-fg-muted">
      {formatDate(c.notAfter)}
      <span className={cx("ml-1.5 text-xs", tone)}>{hint}</span>
    </span>
  );
}

export function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

const notRunningText = "Certificates, revocations and the CRL are stored in the CA's database and are only available while the CA is running.";

export function CertificatesTab({ ca }: { ca: CA }) {
  const canEdit = useCanEdit(ca);
  const [search, setSearch] = useState("");
  const q = useDebounced(search.trim(), 300);
  const [status, setStatus] = useState<"" | CertStatus>("");
  const [internal, setInternal] = useState(false);
  const [offset, setOffset] = useState(0);
  const [detail, setDetail] = useState<string | null>(null);
  const [issue, setIssue] = useState<IssuePreset | null>(null);
  const [revoke, setRevoke] = useState<IssuedCert | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  useEffect(() => setOffset(0), [q, status, internal]);

  const params = new URLSearchParams({ offset: String(offset), limit: String(PAGE) });
  if (q) params.set("q", q);
  if (status) params.set("status", status);
  if (internal) params.set("internal", "true");
  const list = useQuery({
    queryKey: [...certsKey(ca.id), params.toString()],
    queryFn: () => api.get<CertList>(`/cas/${ca.id}/certificates?${params}`),
    placeholderData: keepPreviousData,
    retry: false,
  });
  const crl = useQuery({
    queryKey: crlKey(ca.id),
    queryFn: () => api.get<CRLInfo>(`/cas/${ca.id}/crl`),
    retry: false,
    enabled: !list.error,
  });

  const counts = list.data?.counts ?? {};
  const total = list.data?.total ?? 0;

  return (
    <RequireRunning ca={ca} error={list.error} text={notRunningText}>
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-sm text-fg-subtle">All certificates issued by this CA, regardless of the provisioner.</p>
          {canEdit && <Button onClick={() => setIssue({})}>Issue certificate</Button>}
        </div>
        {notice && <Alert tone="success">{notice}</Alert>}

        <Card className="overflow-hidden">
          <div className="flex flex-wrap items-center gap-3 border-b border-line p-3">
            <div className="relative min-w-48 flex-1">
              <svg className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-fg-subtle" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
                <path d="m13.5 13.5-3-3M11.25 7a4.25 4.25 0 1 1-8.5 0 4.25 4.25 0 0 1 8.5 0Z" strokeLinecap="round" />
              </svg>
              <input
                type="search"
                aria-label="Search"
                placeholder="Name, SAN, serial number or provisioner"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className={cx(inputClass, "h-8 pl-8")}
              />
            </div>
            <div className="w-44">
              <Select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value as "" | CertStatus)}>
                <option value="">All statuses</option>
                {(["valid", "expired", "revoked"] as CertStatus[]).map((s) => (
                  <option key={s} value={s}>
                    {certStatusLabel[s]} ({counts[s] ?? 0})
                  </option>
                ))}
              </Select>
            </div>
            <Checkbox label={`CA Manager admin certificates (${counts.internal ?? 0})`} checked={internal} onChange={(e) => setInternal(e.target.checked)} />
          </div>

          {list.isPending ? (
            <Loading />
          ) : total === 0 ? (
            <EmptyState title={q || status ? "No matches" : "No certificates yet"}>
              {q || status ? "No certificate matches the search and filter." : "This CA has not issued any certificates yet."}
            </EmptyState>
          ) : (
            <>
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead className={table.thead}>
                    <tr>
                      <th className={table.th}>Name</th>
                      <th className={cx(table.th, "hidden sm:table-cell")}>Status</th>
                      <th className={cx(table.th, "hidden md:table-cell")}>Issued</th>
                      <th className={table.th}>Valid until</th>
                      <th className={cx(table.th, "hidden lg:table-cell")}>Provisioner</th>
                    </tr>
                  </thead>
                  <tbody className={cx(table.tbody, list.isFetching && list.isPlaceholderData && "opacity-60")}>
                    {(list.data?.items ?? []).map((c) => {
                      const sans = sansOf(c).filter((s) => s !== c.commonName);
                      return (
                        <tr key={c.serial} className={cx(table.tr, "cursor-pointer")} onClick={() => setDetail(c.serial)}>
                          <td className={cx(table.td, "max-w-xs min-w-36")}>
                            <button type="button" className="text-left font-medium [overflow-wrap:anywhere] text-fg">
                              {c.commonName || sansOf(c)[0] || c.serialHex}
                            </button>
                            {sans.length > 0 && (
                              <div className="mt-0.5 truncate text-xs text-fg-subtle" title={sans.join(", ")}>
                                {sans.slice(0, 3).join(", ")}
                                {sans.length > 3 && ` +${sans.length - 3}`}
                              </div>
                            )}
                            <div className="mt-1 sm:hidden">
                              <Badge tone={statusTone[c.status]}>{certStatusLabel[c.status]}</Badge>
                            </div>
                          </td>
                          <td className={cx(table.td, "hidden whitespace-nowrap sm:table-cell")}>
                            <span className="inline-flex gap-1">
                              <Badge tone={statusTone[c.status]}>{certStatusLabel[c.status]}</Badge>
                              {c.internal && <Badge tone="gray">Internal</Badge>}
                            </span>
                          </td>
                          <td className={cx(table.td, "tabular hidden whitespace-nowrap text-fg-muted md:table-cell")}>{formatDate(c.notBefore)}</td>
                          <td className={cx(table.td, "sm:whitespace-nowrap")}>
                            <CertExpiry c={c} />
                          </td>
                          <td className={cx(table.td, "hidden text-fg-muted lg:table-cell")}>
                            {c.provisioner ? `${c.provisioner.name} (${c.provisioner.type})` : "–"}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-2.5 text-[13px] text-fg-subtle">
                <span className="tabular">
                  {offset + 1}–{Math.min(offset + PAGE, total)} of {total}
                </span>
                <div className="flex gap-2">
                  <Button size="sm" variant="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                    Previous
                  </Button>
                  <Button size="sm" variant="secondary" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
                    Next
                  </Button>
                </div>
              </div>
            </>
          )}
        </Card>

        <CRLCard ca={ca} crl={crl.data} error={crl.error} />

        <DetailModal
          ca={ca}
          serial={detail}
          canEdit={canEdit}
          onClose={() => setDetail(null)}
          onRevoke={(c) => setRevoke(c)}
          onRenew={(c) => {
            setDetail(null);
            const hours = Math.round((new Date(c.notAfter).getTime() - new Date(c.notBefore).getTime()) / 3_600_000);
            setIssue({ commonName: c.commonName, sans: sansOf(c), replaces: c.serial, replacesLabel: c.commonName || c.serialHex, validityHours: hours });
          }}
        />
        <IssueModal
          ca={ca}
          preset={issue}
          onClose={() => setIssue(null)}
          onIssued={() => {
            setNotice(null);
            void list.refetch();
            void crl.refetch();
          }}
        />
        <RevokeModal
          ca={ca}
          cert={revoke}
          crlAvailable={!!crl.data?.available}
          onClose={() => setRevoke(null)}
          onRevoked={(c) => {
            setRevoke(null);
            setDetail(null);
            setNotice(`Certificate “${c.commonName || c.serialHex}” was revoked.`);
          }}
        />
      </div>
    </RequireRunning>
  );
}

// ---- CRL --------------------------------------------------------------------

function CRLCard({ ca, crl, error }: { ca: CA; crl?: CRLInfo; error: unknown }) {
  return (
    <section aria-label="Revocation list (CRL)">
      <Card>
        <CardHeader
          title="Revocation list (CRL)"
          actions={
            crl?.available &&
            crl.pem && (
              <>
                <Button size="sm" variant="secondary" onClick={() => downloadText(`${ca.name}-crl.pem`, crl.pem!)}>
                  PEM
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => saveBlob(new Blob([pemToDer(crl.pem!)], { type: "application/pkix-crl" }), `${ca.name}.crl`)}
                >
                  DER
                </Button>
              </>
            )
          }
        />
        <div className="px-4 py-3.5 text-sm">
          {error ? (
            <Alert>{errorMessage(error)}</Alert>
          ) : !crl ? (
            <span className="text-fg-subtle">Loading …</span>
          ) : !crl.available ? (
            <p className="text-[13px] text-fg-subtle">
              {crl.message} You can enable it in the “Configuration” tab. Without a CRL, clients do not learn about revocations.
            </p>
          ) : (
            <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-2 lg:grid-cols-4">
              <Fact label="Entries">{crl.entries.length}</Fact>
              <Fact label="Number">{crl.number ?? "–"}</Fact>
              <Fact label="Created">{formatDate(crl.thisUpdate)}</Fact>
              <Fact label="Next update">{formatDate(crl.nextUpdate)}</Fact>
              <div className="sm:col-span-2 lg:col-span-4">
                <Fact label="Download URL for clients">
                  <CopyValue value={`${ca.url}/crl`} />
                </Fact>
              </div>
            </dl>
          )}
        </div>
      </Card>
    </section>
  );
}

export function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-fg-subtle">{label}</dt>
      <dd className="tabular mt-0.5 text-fg">{children}</dd>
    </div>
  );
}

// ---- Details ----------------------------------------------------------------

export function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-1 py-2 sm:grid-cols-[10rem_minmax(0,1fr)] sm:gap-4">
      <dt className="text-[13px] text-fg-subtle">{label}</dt>
      <dd className="min-w-0 text-sm break-words text-fg">{children}</dd>
    </div>
  );
}

function DetailModal({
  ca,
  serial,
  canEdit,
  onClose,
  onRevoke,
  onRenew,
}: {
  ca: CA;
  serial: string | null;
  canEdit: boolean;
  onClose: () => void;
  onRevoke: (c: IssuedCert) => void;
  onRenew: (c: IssuedCert) => void;
}) {
  const q = useQuery({
    queryKey: [...certsKey(ca.id), "detail", serial],
    queryFn: () => api.get<{ certificate: IssuedCert }>(`/cas/${ca.id}/certificates/${serial}`).then((r) => r.certificate),
    enabled: !!serial,
  });
  const c = q.data;
  return (
    <Modal
      open={!!serial}
      wide
      title="Certificate"
      onClose={onClose}
      footer={
        <>
          {c && canEdit && !c.internal && (
            <>
              {c.status !== "revoked" && (
                <Button variant="danger-subtle" className="mr-auto" onClick={() => onRevoke(c)}>
                  Revoke
                </Button>
              )}
              <Button variant="secondary" onClick={() => onRenew(c)}>
                Reissue
              </Button>
            </>
          )}
          <Button onClick={onClose}>Close</Button>
        </>
      }
    >
      {q.isError ? (
        <Alert>{errorMessage(q.error)}</Alert>
      ) : !c ? (
        <Loading />
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[15px] font-semibold break-all text-fg">{c.commonName || c.serialHex}</span>
            <Badge tone={statusTone[c.status]}>{certStatusLabel[c.status]}</Badge>
            {c.internal && <Badge tone="gray">CA Manager admin certificate</Badge>}
          </div>
          {c.revocation && (
            <Alert>
              Revoked on {formatDate(c.revocation.revokedAt)} – {revocationReasonLabel(c.revocation.reasonCode)}
              {c.revocation.reason && `: ${c.revocation.reason}`}
              {c.revocation.acme && " (via ACME)"}
            </Alert>
          )}
          <dl className="divide-y divide-line">
            <DetailRow label="Subject">{c.subject || "–"}</DetailRow>
            {(c.dnsNames?.length ?? 0) > 0 && <DetailRow label="DNS names">{c.dnsNames!.join(", ")}</DetailRow>}
            {(c.ipAddresses?.length ?? 0) > 0 && <DetailRow label="IP addresses">{c.ipAddresses!.join(", ")}</DetailRow>}
            {(c.emailAddresses?.length ?? 0) > 0 && <DetailRow label="Email">{c.emailAddresses!.join(", ")}</DetailRow>}
            {(c.uris?.length ?? 0) > 0 && <DetailRow label="URIs">{c.uris!.join(", ")}</DetailRow>}
            <DetailRow label="Valid from">{formatDate(c.notBefore)}</DetailRow>
            <DetailRow label="Valid until">
              <CertExpiry c={c} />
            </DetailRow>
            <DetailRow label="Key">{c.keyAlgorithm}</DetailRow>
            <DetailRow label="Provisioner">{c.provisioner ? `${c.provisioner.name} (${c.provisioner.type})` : "–"}</DetailRow>
            <DetailRow label="Issuer">{c.issuer}</DetailRow>
            <DetailRow label="Serial number">
              <code className="font-mono text-xs break-all">{c.serial}</code>
              <div className="font-mono text-xs break-all text-fg-subtle">hex {c.serialHex}</div>
            </DetailRow>
          </dl>
          {c.pem && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">PEM</span>
                <div className="flex items-center gap-1">
                  <CopyButton text={c.pem} />
                  <button
                    type="button"
                    className="rounded px-2 py-1 text-xs font-medium text-fg hover:bg-subtle"
                    onClick={() => downloadText(`${fileBase(c)}.crt`, c.pem!)}
                  >
                    Download
                  </button>
                </div>
              </div>
              <pre className="max-h-48 overflow-auto rounded-md bg-subtle p-3 font-mono text-xs ring-1 ring-line ring-inset">
                {c.pem}
              </pre>
            </div>
          )}
          {c.internal && (
            <p className="text-xs text-fg-subtle">Short-lived certificate CA Manager uses to authenticate to the admin API. It is renewed automatically.</p>
          )}
        </div>
      )}
    </Modal>
  );
}

// ---- Issue ------------------------------------------------------------------

interface IssuePreset {
  commonName?: string;
  sans?: string[];
  replaces?: string;
  replacesLabel?: string;
  validityHours?: number;
}

function IssueModal({ ca, preset, onClose, onIssued }: { ca: CA; preset: IssuePreset | null; onClose: () => void; onIssued: () => void }) {
  const qc = useQueryClient();
  const open = !!preset;
  const [mode, setMode] = useState<"generate" | "csr">("generate");
  const [cn, setCn] = useState("");
  const [sans, setSans] = useState("");
  const [keyType, setKeyType] = useState("EC-P256");
  const [keyPassword, setKeyPassword] = useState("");
  const [csr, setCsr] = useState("");
  const [validity, setValidity] = useState("");
  const [unit, setUnit] = useState<"h" | "d">("d");
  const [revokeOld, setRevokeOld] = useState(true);
  const [result, setResult] = useState<IssueResult | null>(null);

  const cfg = useQuery({
    queryKey: caConfigKey(ca.id),
    queryFn: () => api.get<CAConfig>(`/cas/${ca.id}/config`),
    enabled: open,
  });
  const s = cfg.data?.settings;

  useEffect(() => {
    if (preset) {
      setMode("generate");
      setCn(preset.commonName ?? "");
      setSans((preset.sans ?? []).join("\n"));
      setKeyPassword("");
      setCsr("");
      const h = preset.validityHours ?? 0;
      setUnit(h > 0 && h % 24 === 0 ? "d" : h > 0 ? "h" : "d");
      setValidity(h > 0 ? String(h % 24 === 0 ? h / 24 : h) : "");
      setRevokeOld(true);
      setResult(null);
    }
  }, [preset]);

  const issue = useMutation({
    mutationFn: () => {
      const n = Number(validity);
      const body: Record<string, unknown> = {
        validity: validity && n > 0 ? `${unit === "d" ? n * 24 : n}h` : "",
        replaces: preset?.replaces ?? "",
        revokeReplaced: !!preset?.replaces && revokeOld,
      };
      if (mode === "csr") body.csr = csr;
      else Object.assign(body, { commonName: cn, sans: sans.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean), keyType, keyPassword });
      return api.post<IssueResult>(`/cas/${ca.id}/certificates`, body);
    },
    onSuccess: (res) => {
      setResult(res);
      setKeyPassword("");
      void qc.invalidateQueries({ queryKey: certsKey(ca.id) });
      onIssued();
    },
  });

  function close() {
    issue.reset();
    setResult(null);
    onClose();
  }

  async function readFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (f) setCsr(await f.text());
    e.target.value = "";
  }

  const name = result ? fileBase(result.certificate) : "";

  return (
    <Modal
      open={open}
      wide
      title={result ? "Certificate issued" : preset?.replaces ? "Reissue certificate" : "Issue certificate"}
      onClose={close}
      footer={
        result ? (
          <Button onClick={close}>Done</Button>
        ) : (
          <>
            <Button variant="secondary" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" form="issue-cert" loading={issue.isPending}>
              Issue
            </Button>
          </>
        )
      }
    >
      {result ? (
        <div className="space-y-4">
          <Alert tone="success">
            Issued for <strong>{result.certificate.commonName}</strong>, valid until {formatDate(result.certificate.notAfter)}.
            {result.replacedRevoked && " The old certificate was revoked."}
          </Alert>
          {result.revokeError && <Alert>The old certificate could not be revoked: {result.revokeError}</Alert>}
          <div className="grid gap-3 sm:grid-cols-2">
            <DownloadTile title="Certificate" file={`${name}.crt`} text={result.certificatePem} />
            <DownloadTile title="Certificate with chain" file={`${name}.fullchain.pem`} text={result.chainPem} hint="For web servers (leaf + intermediate)" />
          </div>
          {result.privateKeyPem && (
            <div className="space-y-2">
              <Alert tone="info">
                The private key is shown <strong>only once</strong> and is not stored.
                {result.privateKeyPem.includes("ENCRYPTED") ? " It is encrypted with the password you entered." : " It is unencrypted – transfer and store it securely."}
              </Alert>
              <DownloadTile title="Private key" file={`${name}.key`} text={result.privateKeyPem} />
            </div>
          )}
        </div>
      ) : (
        <form
          id="issue-cert"
          className="space-y-4"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            issue.mutate();
          }}
        >
          {issue.isError && <Alert>{errorMessage(issue.error)}</Alert>}
          {preset?.replaces && (
            <Alert tone="info">
              Replaces “{preset.replacesLabel}”. Names and lifetime have been copied; a new key is generated (or a new CSR is used).
              <div className="mt-2">
                <Checkbox label="Revoke the old certificate after issuance (reason: superseded)" checked={revokeOld} onChange={(e) => setRevokeOld(e.target.checked)} />
              </div>
            </Alert>
          )}

          <Segmented
            label="Key source"
            value={mode}
            onChange={setMode}
            items={[
              ["generate", "Generate key"],
              ["csr", "Own CSR"],
            ]}
          />

          {mode === "generate" ? (
            <>
              <TextInput label="Common name" value={cn} onChange={(e) => setCn(e.target.value)} placeholder="app.example.com" hint="Empty = first SAN." />
              <TextArea
                label="Subject alternative names"
                rows={3}
                value={sans}
                onChange={(e) => setSans(e.target.value)}
                placeholder={"app.example.com\nwww.example.com\n10.0.0.5"}
                hint="One entry per line: DNS names, IP addresses, email addresses or URIs. Empty = common name."
              />
              <div className="grid gap-4 sm:grid-cols-2">
                <Select label="Key type" value={keyType} onChange={(e) => setKeyType(e.target.value)}>
                  {leafKeyTypes.map(([v, l]) => (
                    <option key={v} value={v}>
                      {l}
                    </option>
                  ))}
                </Select>
                <TextInput
                  label="Password for the key (optional)"
                  type="password"
                  autoComplete="new-password"
                  value={keyPassword}
                  onChange={(e) => setKeyPassword(e.target.value)}
                  hint="At least 8 characters. Empty = unencrypted."
                />
              </div>
            </>
          ) : (
            <div className="space-y-2">
              <TextArea
                label="Certificate signing request (PEM)"
                rows={8}
                value={csr}
                onChange={(e) => setCsr(e.target.value)}
                placeholder="-----BEGIN CERTIFICATE REQUEST-----"
                hint="The common name and all SANs are taken from the CSR. The CSR must contain at least one SAN."
              />
              <label className="inline-flex cursor-pointer text-sm font-medium text-fg underline decoration-line-strong underline-offset-4 hover:decoration-fg">
                Choose file …
                <input type="file" accept=".csr,.pem,.req,.txt" className="sr-only" onChange={(e) => void readFile(e)} />
              </label>
            </div>
          )}

          <div className="space-y-1.5">
            <div className="text-[13px] font-medium text-fg">Lifetime</div>
            <div className="flex gap-2">
              <div className="w-32">
                <input
                  type="number"
                  min={1}
                  aria-label="Lifetime"
                  value={validity}
                  onChange={(e) => setValidity(e.target.value)}
                  placeholder="Default"
                  className={cx(inputClass, "h-8")}
                />
              </div>
              <div className="w-32">
                <Select aria-label="Unit" value={unit} onChange={(e) => setUnit(e.target.value as "h" | "d")}>
                  <option value="d">Days</option>
                  <option value="h">Hours</option>
                </Select>
              </div>
            </div>
            <p className="text-xs text-fg-subtle">
              {s ? `Empty = CA default (${s.defaultCertDuration}), allowed: ${s.minCertDuration} to ${s.maxCertDuration}.` : "Empty = CA default."}
            </p>
          </div>
        </form>
      )}
    </Modal>
  );
}

export function DownloadTile({ title, file, text, hint, type }: { title: string; file: string; text: string; hint?: string; type?: string }) {
  return (
    <div role="group" aria-label={title} className="flex items-center justify-between gap-3 rounded-md px-3 py-2.5 ring-1 ring-line ring-inset">
      <div className="min-w-0">
        <div className="text-sm font-medium text-fg">{title}</div>
        <div className="truncate font-mono text-xs text-fg-subtle">{file}</div>
        {hint && <div className="text-xs text-fg-subtle">{hint}</div>}
      </div>
      <div className="flex shrink-0 items-center gap-1">
        <CopyButton text={text} />
        <Button size="sm" variant="secondary" onClick={() => downloadText(file, text, type)}>
          Download
        </Button>
      </div>
    </div>
  );
}

// ---- Revoke -----------------------------------------------------------------

function RevokeModal({
  ca,
  cert,
  crlAvailable,
  onClose,
  onRevoked,
}: {
  ca: CA;
  cert: IssuedCert | null;
  crlAvailable: boolean;
  onClose: () => void;
  onRevoked: (c: IssuedCert) => void;
}) {
  const qc = useQueryClient();
  const [reasonCode, setReasonCode] = useState(0);
  const [reason, setReason] = useState("");
  useEffect(() => {
    if (cert) {
      setReasonCode(0);
      setReason("");
    }
  }, [cert]);
  const revoke = useMutation({
    mutationFn: (c: IssuedCert) => api.post(`/cas/${ca.id}/certificates/${c.serial}/revoke`, { reasonCode, reason }),
    onSuccess: (_, c) => {
      void qc.invalidateQueries({ queryKey: certsKey(ca.id) });
      void qc.invalidateQueries({ queryKey: crlKey(ca.id) });
      revoke.reset();
      onRevoked(c);
    },
  });
  function close() {
    revoke.reset();
    onClose();
  }
  return (
    <Modal
      open={!!cert}
      title="Revoke certificate"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button variant="danger" loading={revoke.isPending} onClick={() => cert && revoke.mutate(cert)}>
            Revoke permanently
          </Button>
        </>
      }
    >
      {cert && (
        <div className="space-y-4">
          {revoke.isError && <Alert>{errorMessage(revoke.error)}</Alert>}
          <p>
            <strong className="break-all text-fg">{cert.commonName || cert.serialHex}</strong> will be revoked. This cannot
            be undone; the CA no longer renews revoked certificates.
          </p>
          {!crlAvailable && (
            <Alert tone="info">The CRL is disabled for this CA. Clients that only check the CRL will therefore not notice the revocation.</Alert>
          )}
          <Select label="Reason" value={reasonCode} onChange={(e) => setReasonCode(Number(e.target.value))}>
            {revocationReasons.map(([code, label]) => (
              <option key={code} value={code}>
                {label}
              </option>
            ))}
          </Select>
          <TextInput label="Note (optional)" maxLength={200} value={reason} onChange={(e) => setReason(e.target.value)} />
        </div>
      )}
    </Modal>
  );
}
