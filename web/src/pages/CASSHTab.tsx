import { useEffect, useState, type ChangeEvent, type FormEvent, type ReactNode } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  certStatusLabel,
  downloadText,
  errorMessage,
  formatDate,
  revocationReasonLabel,
  revocationReasons,
  sshCertTypeLabel,
  sshKeyTypes,
  type ApplyResult,
  type CA,
  type CertStatus,
  type SSHCert,
  type SSHCertList,
  type SSHCertType,
  type SSHInfo,
  type SSHIssueResult,
  type SSHLimits,
} from "../api";
import { CopyButton, CopyValue } from "../components/ca";
import { Alert, Badge, Button, Card, CardHeader, Checkbox, EmptyState, Loading, Modal, Segmented, Select, TextArea, TextInput, cx, inputClass, linkClass, table } from "../components/ui";
import { RequireRunning, useCanEdit, useProvisioners } from "./CAAdminTabs";
import { DetailRow, DownloadTile, useDebounced } from "./CACertsTab";
import { casKey } from "./CAsPage";

const sshKey = (id: string) => [...casKey, "ssh", id] as const;
const sshCertsKey = (id: string) => [...casKey, "ssh-certificates", id] as const;
const PAGE = 50;
export const textType = "text/plain";

export const statusTone: Record<CertStatus, "green" | "gray" | "red"> = { valid: "green", expired: "gray", revoked: "red" };

/** Makes a Go duration such as “720h” readable. */
export function fmtDuration(d: string): string {
  const h = /^(\d+)h$/.exec(d);
  if (h) {
    const n = Number(h[1]);
    if (n % 24 === 0) return n === 24 ? "1 day" : `${n / 24} days`;
    return `${n} h`;
  }
  const m = /^(\d+)m$/.exec(d);
  if (m) return `${m[1]} min`;
  return d;
}

export function fileBase(keyId: string): string {
  const base = keyId.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^[._]+/, "");
  return base || "id_ssh";
}

export function SSHExpiry({ c }: { c: SSHCert }) {
  if (c.status !== "valid") return <span className="tabular text-fg-subtle">{formatDate(c.validBefore)}</span>;
  const end = new Date(c.validBefore).getTime();
  const left = end - Date.now();
  const share = left / Math.max(1, end - new Date(c.validAfter).getTime());
  const tone = share < 0.1 ? "text-danger" : share < 0.25 ? "text-warning" : "text-fg-subtle";
  const hours = Math.floor(left / 3_600_000);
  const hint = hours < 48 ? `${hours} h left` : `${Math.floor(hours / 24)} days left`;
  return (
    <span className="tabular text-fg-muted">
      {formatDate(c.validBefore)}
      <span className={cx("ml-1.5 text-xs", tone)}>{hint}</span>
    </span>
  );
}

export function SSHTab({ ca }: { ca: CA }) {
  const info = useQuery({ queryKey: sshKey(ca.id), queryFn: () => api.get<SSHInfo>(`/cas/${ca.id}/ssh`) });
  if (info.isPending) return <Loading />;
  if (info.isError) return <Alert>{errorMessage(info.error)}</Alert>;
  if (!info.data.enabled) return <EnableSSH ca={ca} />;
  return (
    <div className="space-y-4">
      <TrustCards ca={ca} info={info.data} />
      <SSHCertificates ca={ca} info={info.data} />
    </div>
  );
}

// ---- Enable -----------------------------------------------------------------

function EnableSSH({ ca }: { ca: CA }) {
  const qc = useQueryClient();
  const canEdit = useCanEdit(ca);
  const [confirm, setConfirm] = useState(false);
  const running = ca.status.state === "running";
  const enable = useMutation({
    mutationFn: () => api.post<ApplyResult>(`/cas/${ca.id}/ssh/enable`),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: casKey });
      if (!res.rolledBack) setConfirm(false);
    },
  });
  const res = enable.data;
  return (
    <Card>
      <EmptyState title="SSH is not enabled for this CA">
        With SSH, the CA issues certificates for OpenSSH: for users who sign in to servers and for hosts, so that
        clients can verify their identity without a “known_hosts” prompt.
        {canEdit && (
          <div className="mt-4">
            <Button variant="primary" onClick={() => setConfirm(true)}>
              Enable SSH
            </Button>
          </div>
        )}
      </EmptyState>
      <Modal
        open={confirm}
        title="Enable SSH"
        onClose={() => {
          enable.reset();
          setConfirm(false);
        }}
        footer={
          <>
            <Button variant="secondary" onClick={() => setConfirm(false)}>
              Cancel
            </Button>
            <Button variant="primary" loading={enable.isPending} onClick={() => enable.mutate()}>
              {running ? "Enable and restart" : "Enable"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {enable.isError && <Alert>{errorMessage(enable.error)}</Alert>}
          {res?.rolledBack && (
            <Alert>
              The CA did not start with SSH and is running with the previous configuration again. {res.startError}
            </Alert>
          )}
          <p>
            CA Manager generates two Ed25519 keys – one for user and one for host certificates – and encrypts them
            with the CA's password. The configuration gets a new <code className="font-mono text-xs">ssh</code> section.
          </p>
          {running && <p>The CA is briefly restarted for this.</p>}
        </div>
      </Modal>
    </Card>
  );
}

// ---- Set up trust -----------------------------------------------------------

export function CodeBlock({ label, code }: { label: string; code: string }) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[13px] font-medium text-fg">{label}</span>
        <CopyButton text={code} />
      </div>
      <pre className="overflow-x-auto rounded-md bg-subtle p-3 font-mono text-xs leading-5 ring-1 ring-line ring-inset">{code}</pre>
    </div>
  );
}

/** Value for the shell, quoted if necessary. */
function shellArg(v: string): string {
  return /^[\w@%+=:,./-]+$/.test(v) ? v : `'${v.replace(/'/g, "'\\''")}'`;
}

/** Call of the setup script with the Keycloak details. */
function KeycloakSetup({ ca, userKey, base }: { ca: CA; userKey: string; base: string }) {
  const provisioners = useProvisioners(ca);
  // Suggestion from the first OIDC provisioner whose address looks like Keycloak.
  const known = (provisioners.data ?? [])
    .map((p) => p.provisioner.details?.OIDC)
    .map((o) => ({ groups: o?.groups, m: /^(https:\/\/.+)\/realms\/([^/]+)/.exec(o?.configurationEndpoint ?? "") }))
    .find((x) => x.m);
  const [edited, setEdited] = useState<Partial<Record<"url" | "realm" | "client" | "group" | "sudo" | "local", string>>>({});
  const v = {
    url: known?.m?.[1] ?? "",
    realm: known?.m?.[2] ?? "",
    client: "sssd",
    group: known?.groups?.[0]?.replace(/^\//, "") ?? "ssh-users",
    sudo: "",
    local: "",
    ...edited,
  };
  const field = (k: keyof typeof v) => ({ value: v[k], onChange: (e: ChangeEvent<HTMLInputElement>) => setEdited({ ...edited, [k]: e.target.value.trim() }) });
  const args: [string, string][] = [
    ["--ca", base],
    ["--ca-key", userKey],
    ["--keycloak", v.url || "https://keycloak.example.com"],
    ["--realm", v.realm || "company"],
    ["--client", v.client],
    ["--group", v.group],
    ["--sudo-group", v.sudo],
    ["--local", v.local],
  ];
  const command = [
    `curl -fsSo setup.sh ${base}/setup.sh`,
    ["sudo bash setup.sh", ...args.filter(([, x]) => x).map(([k, x]) => `${k} ${shellArg(x)}`)].join(" \\\n  "),
  ].join("\n");

  return (
    <div className="space-y-4">
      <p className="text-[13px] text-fg-muted">
        Keycloak users sign in with their certificate without anyone creating an account on the server. The script
        requires Ubuntu 26.04 or later and asks for the client secret.
      </p>
      <div className="grid gap-4 sm:grid-cols-3">
        <TextInput label="Keycloak address" type="url" placeholder="https://keycloak.example.com" {...field("url")} />
        <TextInput label="Realm" placeholder="company" {...field("realm")} />
        <TextInput label="Client for the server" {...field("client")} hint="With read access to users and groups." />
        <TextInput label="Group with access" {...field("group")} />
        <TextInput label="Group with sudo (optional)" placeholder="server-admins" {...field("sudo")} hint="sudo without a password, i.e. full privileges." />
        <TextInput label="Local accounts (optional)" placeholder="admin1,backup1" {...field("local")} hint="Kept for emergency access. Empty = the user running sudo." />
      </div>
      <CodeBlock label="Run on the SSH server" code={command} />
      <p className="text-xs text-fg-subtle">
        All other local accounts lose SSH access; the script lists them and asks first. Every 5 minutes, the server
        picks up the revocation list, blocked users and groups. Existing sessions continue.
      </p>
    </div>
  );
}

function TrustCards({ ca, info }: { ca: CA; info: SSHInfo }) {
  const user = (info.userPublicKey ?? "").trim();
  const host = (info.hostPublicKey ?? "").trim();
  const origin = window.location.origin;
  const pub = (file: string) => `${origin}/api/public/cas/${ca.id}/ssh/${file}`;
  const [setup, setSetup] = useState<"plain" | "keycloak">("plain");
  const krl = info.krlPath ? origin + info.krlPath : "";
  const domain = ca.dnsNames.find((d) => d.includes(".") && !/^[\d.]+$/.test(d))?.replace(/^[^.]+/, "*") ?? "*.example.com";

  const server = [
    `curl -fsSo /etc/ssh/ssh_user_ca.pub ${pub("user_ca.pub")}`,
    ...(krl ? [`curl -fsSo /etc/ssh/revoked_keys.krl ${krl}`] : []),
    "",
    "# /etc/ssh/sshd_config",
    "TrustedUserCAKeys /etc/ssh/ssh_user_ca.pub",
    ...(krl ? ["RevokedKeys /etc/ssh/revoked_keys.krl"] : []),
    "HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub",
  ].join("\n");

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader
          title="User CA"
          description="Servers use it to trust user certificates."
          actions={
            user && (
              <Button size="sm" variant="secondary" onClick={() => downloadText(`${ca.name}-ssh_user_ca.pub`, user + "\n", textType)}>
                Download
              </Button>
            )
          }
        />
        <div className="space-y-3 px-4 py-3.5">
          {user ? <CopyValue value={user} /> : <p className="text-[13px] text-fg-subtle">Key not available – is the CA running?</p>}
          <p className="text-xs text-fg-subtle">
            Available without signing in: <code className="font-mono break-all">{pub("user_ca.pub")}</code>
          </p>
        </div>
      </Card>
      <Card>
        <CardHeader
          title="Host CA"
          description="Clients use it to verify host certificates."
          actions={
            host && (
              <Button size="sm" variant="secondary" onClick={() => downloadText(`${ca.name}-ssh_host_ca.pub`, host + "\n", textType)}>
                Download
              </Button>
            )
          }
        />
        <div className="space-y-3 px-4 py-3.5">
          {host ? (
            <>
              <div className="text-[13px] text-fg-subtle">
                Line for <code className="font-mono text-xs">~/.ssh/known_hosts</code> (adjust the pattern to your hostnames):
              </div>
              <CopyValue value={`@cert-authority ${domain} ${host}`} />
            </>
          ) : (
            <p className="text-[13px] text-fg-subtle">Key not available – is the CA running?</p>
          )}
          <p className="text-xs text-fg-subtle">
            Available without signing in: <code className="font-mono break-all">{pub("host_ca.pub")}</code>
          </p>
        </div>
      </Card>
      <Card className="lg:col-span-2">
        <CardHeader
          title="Setup on the SSH server"
          description="The server then trusts user certificates from this CA."
        />
        <div className="space-y-4 px-4 py-3.5">
          <Segmented
            label="Accounts on the server"
            value={setup}
            onChange={setSetup}
            items={[
              ["plain", "Existing accounts"],
              ["keycloak", "Keycloak users"],
            ]}
          />
          {setup === "keycloak" ? (
            <KeycloakSetup ca={ca} userKey={user} base={pub("").replace(/\/$/, "")} />
          ) : (
            <>
              <CodeBlock label="Commands and sshd_config" code={server} />
              <p className="text-xs text-fg-subtle">
                sshd does not query the CA itself: it only blocks revoked certificates through the revocation list (KRL). It is best to repeat the
                download regularly with cron or a systemd timer. You can issue the host certificate below.
              </p>
            </>
          )}
        </div>
      </Card>
    </div>
  );
}

// ---- List -------------------------------------------------------------------

const notRunningText = "SSH certificates and revocations are stored in the CA's database and are only available while the CA is running.";

function SSHCertificates({ ca, info }: { ca: CA; info: SSHInfo }) {
  const canEdit = useCanEdit(ca);
  const [search, setSearch] = useState("");
  const q = useDebounced(search.trim(), 300);
  const [status, setStatus] = useState<"" | CertStatus>("");
  const [type, setType] = useState<"" | SSHCertType>("");
  const [offset, setOffset] = useState(0);
  const [detail, setDetail] = useState<string | null>(null);
  const [issue, setIssue] = useState<{ type?: SSHCertType; principals?: string[]; keyId?: string } | null>(null);
  const [revoke, setRevoke] = useState<SSHCert | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  useEffect(() => setOffset(0), [q, status, type]);

  const params = new URLSearchParams({ offset: String(offset), limit: String(PAGE) });
  if (q) params.set("q", q);
  if (status) params.set("status", status);
  if (type) params.set("type", type);
  const list = useQuery({
    queryKey: [...sshCertsKey(ca.id), params.toString()],
    queryFn: () => api.get<SSHCertList>(`/cas/${ca.id}/ssh/certificates?${params}`),
    placeholderData: keepPreviousData,
    retry: false,
  });
  const counts = list.data?.counts ?? {};
  const total = list.data?.total ?? 0;

  return (
    <section aria-label="SSH certificates" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
        <div>
          <h2 className="text-sm font-semibold text-fg">SSH certificates</h2>
          <p className="text-[13px] text-fg-subtle">All SSH certificates issued by this CA, including those issued through other provisioners (e.g. step ssh login).</p>
        </div>
        {canEdit && !list.error && <Button onClick={() => setIssue({})}>Issue SSH certificate</Button>}
      </div>
      {notice && <Alert tone="success">{notice}</Alert>}

      <RequireRunning ca={ca} error={list.error} text={notRunningText}>
        <Card className="overflow-hidden">
          <div className="flex flex-wrap items-center gap-3 border-b border-line p-3">
            <div className="relative min-w-48 flex-1">
              <svg className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-fg-subtle" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
                <path d="m13.5 13.5-3-3M11.25 7a4.25 4.25 0 1 1-8.5 0 4.25 4.25 0 0 1 8.5 0Z" strokeLinecap="round" />
              </svg>
              <input
                type="search"
                aria-label="Search"
                placeholder="Person, key ID, principal, serial number or fingerprint"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className={cx(inputClass, "h-8 pl-8")}
              />
            </div>
            <div className="w-40">
              <Select aria-label="Type" value={type} onChange={(e) => setType(e.target.value as "" | SSHCertType)}>
                <option value="">All types</option>
                {(["user", "host"] as SSHCertType[]).map((t) => (
                  <option key={t} value={t}>
                    {sshCertTypeLabel[t]} ({counts[t] ?? 0})
                  </option>
                ))}
              </Select>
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
          </div>

          {list.isPending ? (
            <Loading />
          ) : total === 0 ? (
            <EmptyState title={q || status || type ? "No matches" : "No SSH certificates yet"}>
              {q || status || type ? "No certificate matches the search and filter." : "This CA has not issued any SSH certificates yet."}
            </EmptyState>
          ) : (
            <>
              <div className={table.wrap}>
                <table className={table.table}>
                  <thead className={table.thead}>
                    <tr>
                      <th className={table.th}>Key ID</th>
                      <th className={cx(table.th, "hidden sm:table-cell")}>Type</th>
                      <th className={cx(table.th, "hidden sm:table-cell")}>Status</th>
                      <th className={table.th}>Valid until</th>
                    </tr>
                  </thead>
                  <tbody className={cx(table.tbody, list.isFetching && list.isPlaceholderData && "opacity-60")}>
                    {(list.data?.items ?? []).map((c) => (
                      <tr key={c.serial} className={cx(table.tr, "cursor-pointer")} onClick={() => setDetail(c.serial)}>
                        <td className={cx(table.td, "max-w-sm min-w-36")}>
                          <button type="button" className="text-left font-medium [overflow-wrap:anywhere] text-fg">
                            {c.keyId || c.serial}
                          </button>
                          <div className="mt-0.5 truncate text-xs text-fg-subtle" title={c.principals.join(", ")}>
                            {c.principals.slice(0, 4).join(", ")}
                            {c.principals.length > 4 && ` +${c.principals.length - 4}`}
                          </div>
                          <div className="mt-1 flex gap-1 sm:hidden">
                            <Badge tone="gray">{sshCertTypeLabel[c.type]}</Badge>
                            <Badge tone={statusTone[c.status]}>{certStatusLabel[c.status]}</Badge>
                          </div>
                        </td>
                        <td className={cx(table.td, "hidden text-fg-muted sm:table-cell")}>{sshCertTypeLabel[c.type]}</td>
                        <td className={cx(table.td, "hidden whitespace-nowrap sm:table-cell")}>
                          <Badge tone={statusTone[c.status]}>{certStatusLabel[c.status]}</Badge>
                        </td>
                        <td className={cx(table.td, "sm:whitespace-nowrap")}>
                          <SSHExpiry c={c} />
                        </td>
                      </tr>
                    ))}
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
      </RequireRunning>

      <DetailModal
        ca={ca}
        serial={detail}
        canEdit={canEdit}
        onClose={() => setDetail(null)}
        onRevoke={(c) => setRevoke(c)}
        onRenew={(c) => {
          setDetail(null);
          setIssue({ type: c.type, principals: c.principals, keyId: c.keyId });
        }}
      />
      <IssueModal ca={ca} info={info} preset={issue} onClose={() => setIssue(null)} onIssued={() => setNotice(null)} />
      <RevokeModal
        ca={ca}
        cert={revoke}
        onClose={() => setRevoke(null)}
        onRevoked={(c, count) => {
          setRevoke(null);
          setDetail(null);
          if (count !== undefined) setNotice(`Revoked SSH certificates of “${c.person?.name}”: ${count}. Servers pick this up with the next revocation list.`);
          else setNotice(`SSH certificate “${c.keyId || c.serial}” was revoked. Servers pick this up with the next revocation list.`);
        }}
      />
    </section>
  );
}

// ---- Details ----------------------------------------------------------------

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
  onRevoke: (c: SSHCert) => void;
  onRenew: (c: SSHCert) => void;
}) {
  const q = useQuery({
    queryKey: [...sshCertsKey(ca.id), "detail", serial],
    queryFn: () => api.get<{ certificate: SSHCert }>(`/cas/${ca.id}/ssh/certificates/${serial}`).then((r) => r.certificate),
    enabled: !!serial,
  });
  const c = q.data;
  return (
    <Modal
      open={!!serial}
      wide
      title="SSH certificate"
      onClose={onClose}
      footer={
        <>
          {c && canEdit && (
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
            <span className="text-[15px] font-semibold break-all text-fg">{c.keyId || c.serial}</span>
            <Badge tone="gray">{sshCertTypeLabel[c.type]}</Badge>
            <Badge tone={statusTone[c.status]}>{certStatusLabel[c.status]}</Badge>
          </div>
          {c.revocation && (
            <Alert>
              Revoked on {formatDate(c.revocation.revokedAt)} – {revocationReasonLabel(c.revocation.reasonCode)}
              {c.revocation.reason && `: ${c.revocation.reason}`}
            </Alert>
          )}
          <dl className="divide-y divide-line">
            <DetailRow label={c.type === "host" ? "Hostnames" : "Usernames"}>{c.principals.join(", ") || "–"}</DetailRow>
            {c.person && (
              <DetailRow label="Person">
                {c.person.name}
                {c.person.email && c.person.email !== c.person.name && ` (${c.person.email})`}
                <div className="text-xs break-all text-fg-subtle">signed in through {c.person.issuer}</div>
              </DetailRow>
            )}
            <DetailRow label="Valid from">{formatDate(c.validAfter)}</DetailRow>
            <DetailRow label="Valid until">
              <SSHExpiry c={c} />
            </DetailRow>
            <DetailRow label="Key">
              {c.keyType}
              <div className="font-mono text-xs break-all text-fg-subtle">{c.keyFingerprint}</div>
            </DetailRow>
            <DetailRow label="Signed by">
              {c.type === "host" ? "Host CA" : "User CA"} ({c.signingKeyType})
              <div className="font-mono text-xs break-all text-fg-subtle">{c.signingKeyFingerprint}</div>
            </DetailRow>
            {(c.extensions?.length ?? 0) > 0 && <DetailRow label="Extensions">{c.extensions!.join(", ")}</DetailRow>}
            {c.criticalOptions && Object.keys(c.criticalOptions).length > 0 && (
              <DetailRow label="Critical options">
                {Object.entries(c.criticalOptions).map(([k, v]) => (
                  <div key={k} className="font-mono text-xs break-all">
                    {k}={v}
                  </div>
                ))}
              </DetailRow>
            )}
            <DetailRow label="Serial number">
              <code className="font-mono text-xs break-all">{c.serial}</code>
            </DetailRow>
          </dl>
          {c.certificate && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Certificate</span>
                <div className="flex items-center gap-1">
                  <CopyButton text={c.certificate} />
                  <button
                    type="button"
                    className="rounded px-2 py-1 text-xs font-medium text-fg hover:bg-subtle"
                    onClick={() => downloadText(`${fileBase(c.keyId)}-cert.pub`, c.certificate!, textType)}
                  >
                    Download
                  </button>
                </div>
              </div>
              <pre className="max-h-40 overflow-auto rounded-md bg-subtle p-3 font-mono text-xs break-all whitespace-pre-wrap ring-1 ring-line ring-inset">
                {c.certificate}
              </pre>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

// ---- Issue ------------------------------------------------------------------

function limitHint(l: SSHLimits): string {
  return `Empty = ${fmtDuration(l.default)}, allowed: ${fmtDuration(l.min)} to ${fmtDuration(l.max)}.`;
}

function IssueModal({
  ca,
  info,
  preset,
  onClose,
  onIssued,
}: {
  ca: CA;
  info: SSHInfo;
  preset: { type?: SSHCertType; principals?: string[]; keyId?: string } | null;
  onClose: () => void;
  onIssued: () => void;
}) {
  const qc = useQueryClient();
  const open = !!preset;
  const [type, setType] = useState<SSHCertType>("user");
  const [principals, setPrincipals] = useState("");
  const [keyId, setKeyId] = useState("");
  const [mode, setMode] = useState<"generate" | "own">("generate");
  const [keyType, setKeyType] = useState("Ed25519");
  const [passphrase, setPassphrase] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [validity, setValidity] = useState("");
  const [unit, setUnit] = useState<"h" | "d">("h");
  const [result, setResult] = useState<SSHIssueResult | null>(null);

  useEffect(() => {
    if (preset) {
      const t = preset.type ?? "user";
      setType(t);
      setPrincipals((preset.principals ?? []).join("\n"));
      setKeyId(preset.keyId ?? "");
      setMode(t === "host" ? "own" : "generate");
      setKeyType("Ed25519");
      setPassphrase("");
      setPublicKey("");
      setValidity("");
      setUnit(t === "host" ? "d" : "h");
      setResult(null);
    }
  }, [preset]);

  const issue = useMutation({
    mutationFn: () => {
      const n = Number(validity);
      const body: Record<string, unknown> = {
        type,
        keyId,
        principals: principals.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean),
        validity: validity && n > 0 ? `${unit === "d" ? n * 24 : n}h` : "",
      };
      if (mode === "own") body.publicKey = publicKey;
      else Object.assign(body, { keyType, passphrase });
      return api.post<SSHIssueResult>(`/cas/${ca.id}/ssh/certificates`, body);
    },
    onSuccess: (res) => {
      setResult(res);
      setPassphrase("");
      void qc.invalidateQueries({ queryKey: sshCertsKey(ca.id) });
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
    if (f) setPublicKey((await f.text()).trim());
    e.target.value = "";
  }

  const limits = type === "host" ? info.hostLimits : info.userLimits;
  const base = result ? fileBase(result.certificate.keyId) : "";
  const keyFile = result?.privateKey ? `id_${base}` : base;

  return (
    <Modal
      open={open}
      wide
      title={result ? "SSH certificate issued" : "Issue SSH certificate"}
      onClose={close}
      footer={
        result ? (
          <Button onClick={close}>Done</Button>
        ) : (
          <>
            <Button variant="secondary" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" form="issue-ssh" loading={issue.isPending}>
              Issue
            </Button>
          </>
        )
      }
    >
      {result ? (
        <div className="space-y-4">
          <Alert tone="success">
            {sshCertTypeLabel[result.certificate.type]} certificate for <strong>{result.certificate.principals.join(", ")}</strong>, valid until{" "}
            {formatDate(result.certificate.validBefore)}.
          </Alert>
          <DownloadTile title="Certificate" file={`${keyFile}-cert.pub`} text={result.certificateText} type={textType} />
          {result.privateKey && (
            <div className="space-y-2">
              <Alert tone="info">
                The private key is shown <strong>only once</strong> and is not stored.
                {result.encrypted
                  ? " It is encrypted with the passphrase you entered."
                  : " It is unencrypted – transfer and store it securely."}
              </Alert>
              <div className="grid gap-3 sm:grid-cols-2">
                <DownloadTile title="Private key" file={keyFile} text={result.privateKey} type={textType} />
                <DownloadTile title="Public key" file={`${keyFile}.pub`} text={result.publicKey ?? ""} type={textType} />
              </div>
            </div>
          )}
          <UsageHint type={result.certificate.type} keyFile={keyFile} principal={result.certificate.principals[0] ?? ""} />
        </div>
      ) : (
        <form
          id="issue-ssh"
          className="space-y-4"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            issue.mutate();
          }}
        >
          {issue.isError && <Alert>{errorMessage(issue.error)}</Alert>}
          <Segmented
            label="Certificate type"
            value={type}
            onChange={(t) => {
              setType(t);
              // Hosts already have their key (/etc/ssh/ssh_host_*_key.pub).
              setMode(t === "host" ? "own" : "generate");
              setUnit(t === "host" ? "d" : "h");
            }}
            items={[
              ["user", "User"],
              ["host", "Host"],
            ]}
          />
          <TextArea
            label={type === "host" ? "Hostnames (principals)" : "Usernames (principals)"}
            rows={3}
            value={principals}
            onChange={(e) => setPrincipals(e.target.value)}
            placeholder={type === "host" ? "web1.example.com\nweb1\n10.0.0.7" : "alice\ndeploy"}
            hint={
              type === "host"
                ? "One entry per line: all names and addresses clients use to reach the server."
                : "One entry per line: accounts the user may sign in as."
            }
          />
          <TextInput
            label="Key ID"
            value={keyId}
            onChange={(e) => setKeyId(e.target.value)}
            placeholder={type === "host" ? "web1.example.com" : "alice@example.com"}
            hint="Appears in the sshd logs. Empty = first principal."
          />

          <Segmented
            label="Key"
            value={mode}
            onChange={setMode}
            items={[
              ["generate", "Generate key"],
              ["own", "Own public key"],
            ]}
          />
          {mode === "generate" ? (
            <div className="grid gap-4 sm:grid-cols-2">
              <Select label="Key type" value={keyType} onChange={(e) => setKeyType(e.target.value)}>
                {sshKeyTypes.map(([v, l]) => (
                  <option key={v} value={v}>
                    {l}
                  </option>
                ))}
              </Select>
              <TextInput
                label="Passphrase (optional)"
                type="password"
                autoComplete="new-password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                hint="At least 8 characters. Empty = unencrypted."
              />
            </div>
          ) : (
            <div className="space-y-2">
              <TextArea
                label="Public key"
                rows={3}
                value={publicKey}
                onChange={(e) => setPublicKey(e.target.value)}
                placeholder={type === "host" ? "Contents of /etc/ssh/ssh_host_ed25519_key.pub" : "ssh-ed25519 AAAA… alice@laptop"}
                hint="One line in OpenSSH format. The private key stays where it is."
              />
              <label className={cx(linkClass, "inline-flex cursor-pointer text-sm")}>
                Choose file …
                <input type="file" accept=".pub,.txt" className="sr-only" onChange={(e) => void readFile(e)} />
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
                  <option value="h">Hours</option>
                  <option value="d">Days</option>
                </Select>
              </div>
            </div>
            <p className="text-xs text-fg-subtle">{limitHint(limits)}</p>
          </div>
        </form>
      )}
    </Modal>
  );
}

function UsageHint({ type, keyFile, principal }: { type: SSHCertType; keyFile: string; principal: string }): ReactNode {
  const code =
    type === "user"
      ? `# Store the key and certificate side by side, e.g. in ~/.ssh/\nssh -i ~/.ssh/${keyFile} ${principal || "user"}@server`
      : `# On the server, e.g. as /etc/ssh/ssh_host_ed25519_key-cert.pub\nHostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub`;
  return (
    <div className="space-y-1.5">
      <div className="text-[13px] font-medium text-fg">Usage</div>
      <pre className="overflow-x-auto rounded-md bg-subtle p-3 font-mono text-xs leading-5 ring-1 ring-line ring-inset">{code}</pre>
    </div>
  );
}

// ---- Revoke -----------------------------------------------------------------

function RevokeModal({ ca, cert, onClose, onRevoked }: { ca: CA; cert: SSHCert | null; onClose: () => void; onRevoked: (c: SSHCert, count?: number) => void }) {
  const qc = useQueryClient();
  const [reasonCode, setReasonCode] = useState(0);
  const [reason, setReason] = useState("");
  const [all, setAll] = useState(false);
  useEffect(() => {
    if (cert) {
      setAll(false);
      setReasonCode(0);
      setReason("");
    }
  }, [cert]);
  const revoke = useMutation({
    mutationFn: (c: SSHCert) =>
      api.post<{ count: number } | undefined>(`/cas/${ca.id}/ssh/certificates/${c.serial}/${all ? "revoke-person" : "revoke"}`, { reasonCode, reason }),
    onSuccess: (res, c) => {
      void qc.invalidateQueries({ queryKey: sshCertsKey(ca.id) });
      revoke.reset();
      onRevoked(c, res?.count);
    },
  });
  function close() {
    revoke.reset();
    onClose();
  }
  return (
    <Modal
      open={!!cert}
      title="Revoke SSH certificate"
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
            <strong className="break-all text-fg">{cert.keyId || cert.serial}</strong> will be revoked. This cannot
            be undone.
          </p>
          {cert.person && (
            <Checkbox
              label={`Revoke all valid certificates of “${cert.person.name}”`}
              description="This does not prevent new certificates. To do so, also block the user at the identity provider."
              checked={all}
              onChange={(e) => setAll(e.target.checked)}
            />
          )}
          <Alert tone="info">
            SSH servers only learn about this through the revocation list (KRL). Servers that do not download it regularly accept the
            certificate until it expires.
          </Alert>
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
