import { useState, type FormEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  ApiError,
  b64decode,
  b64encode,
  errorMessage,
  type CA,
  type LinkedPolicy,
  type LinkedProvisioner,
  type LinkedWebhook,
  type ProvisionerType,
  type ProvisionerView,
  type SSHInfo,
  type SshNames,
  type X509Names,
} from "../api";
import { useAuth } from "../auth";
import { CopyValue } from "../components/ca";
import { Alert, Badge, Button, Card, CardHeader, Checkbox, EmptyState, Loading, Modal, Select, TextArea, TextInput } from "../components/ui";
import { casKey } from "./CAsPage";

const provKey = (id: string) => [...casKey, "provisioners", id] as const;
const policyKey = (id: string) => [...casKey, "policy", id] as const;

const lines = (v?: string[]) => (v ?? []).join("\n");
const parseLines = (v: string) =>
  v
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

export function useCanEdit(ca: CA) {
  const { user } = useAuth();
  return user?.role === "admin" && !ca.archivedAt && !ca.move;
}

/** Notice for things that only work while the CA is running. */
export function RequireRunning({ ca, error, children, text }: { ca: CA; error: unknown; children: ReactNode; text?: string }) {
  if (error instanceof ApiError && error.code === "not_running") {
    return (
      <Card>
        <EmptyState title="The CA is not running">
          {text ?? "This only works while the CA is running."}
          {ca.move && " No changes are possible during a move."}
          {ca.archivedAt && " Archived CAs must be restored first."}
        </EmptyState>
      </Card>
    );
  }
  if (error) return <Alert>{errorMessage(error)}</Alert>;
  return children;
}

// =============================================================================
// Provisioners
// =============================================================================

const typeLabel: Record<ProvisionerType, string> = {
  JWK: "JWK",
  ACME: "ACME",
  OIDC: "OIDC",
  X5C: "X5C",
  SSHPOP: "SSHPOP",
};

const provisionerTypes: ProvisionerType[] = ["JWK", "ACME", "OIDC", "X5C", "SSHPOP"];

const typeHelp: Record<string, string> = {
  JWK: "Password-protected key, e.g. for step-cli or automation.",
  ACME: "Automatic certificates for certbot, Caddy, Traefik, cert-manager etc.",
  OIDC: "Sign-in through an identity provider (Entra ID, Keycloak, Google …).",
  X5C: "Issuance based on an existing certificate from a trusted CA.",
  SSHPOP: "Hosts renew their SSH certificate with the existing one (“step ssh renew”); holders can revoke their own.",
};

const challenges = [
  ["HTTP_01", "http-01"],
  ["DNS_01", "dns-01"],
  ["TLS_ALPN_01", "tls-alpn-01"],
] as const;

function provSummary(p: LinkedProvisioner): string {
  const d = p.details ?? {};
  switch (p.type) {
    case "JWK": {
      try {
        const k = JSON.parse(b64decode(d.JWK?.publicKey ?? "")) as { kid?: string; alg?: string };
        return `Key ${k.alg ?? ""} · kid ${(k.kid ?? "").slice(0, 12)}…`;
      } catch {
        return "";
      }
    }
    case "ACME": {
      const c = d.ACME?.challenges?.length ? d.ACME.challenges : ["HTTP_01", "DNS_01", "TLS_ALPN_01"];
      return "Challenges: " + c.map((x) => x.toLowerCase().replace(/_/g, "-")).join(", ");
    }
    case "OIDC":
      return `Client ${d.OIDC?.clientId ?? ""}${d.OIDC?.domains?.length ? " · Domains: " + d.OIDC.domains.join(", ") : ""}`;
    case "X5C":
      return `${(d.X5C?.roots ?? []).map((r) => (b64decode(r).match(/BEGIN CERTIFICATE/g) ?? []).length).reduce((a, b) => a + b, 0)} root certificate(s)`;
    default:
      return "";
  }
}

function durationsSummary(p: LinkedProvisioner): string {
  const d = p.claims?.x509?.durations;
  if (!d || (!d.default && !d.max)) return "CA default";
  return [d.default && `default ${d.default}`, d.max && `max. ${d.max}`].filter(Boolean).join(", ");
}

/** Provisioner types that let clients obtain SSH certificates. */
const sshTypes: ProvisionerType[] = ["JWK", "OIDC", "X5C"];

/** Provisioners of a CA. */
export function useProvisioners(ca: CA) {
  return useQuery({
    queryKey: provKey(ca.id),
    queryFn: () => api.get<{ items: ProvisionerView[] }>(`/cas/${ca.id}/provisioners`).then((r) => r.items),
    retry: false,
  });
}

export function ProvisionersTab({ ca }: { ca: CA }) {
  const canEdit = useCanEdit(ca);
  const qc = useQueryClient();
  const q = useProvisioners(ca);
  const [editing, setEditing] = useState<LinkedProvisioner | "new" | null>(null);
  const [hooksFor, setHooksFor] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const [created, setCreated] = useState<{ name: string; password?: string } | null>(null);

  const del = useMutation({
    mutationFn: (name: string) => api.del(`/cas/${ca.id}/provisioners/${encodeURIComponent(name)}`),
    onSuccess: () => {
      setDeleting(null);
      void qc.invalidateQueries({ queryKey: provKey(ca.id) });
    },
  });

  return (
    <RequireRunning ca={ca} error={q.error}>
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-sm text-fg-subtle">Provisioners define who gets certificates and how.</p>
          {canEdit && <Button onClick={() => setEditing("new")}>Create provisioner</Button>}
        </div>
        {created && (
          <Alert tone="success">
            Provisioner “{created.name}” created.
            {created.password && (
              <div className="mt-2 space-y-1">
                <div>Generated password – shown only once:</div>
                <CopyValue value={created.password} />
              </div>
            )}
          </Alert>
        )}
        {q.isPending ? (
          <Loading />
        ) : q.data?.length === 0 ? (
          <Card>
            <EmptyState title="No provisioners yet">
              Certificates can be issued in the web interface. To let clients request them on their own, you need a provisioner.
            </EmptyState>
          </Card>
        ) : (
          <Card className="overflow-hidden">
            <ul className="divide-y divide-line">
              {(q.data ?? []).map(({ provisioner: p }) => (
                <li key={p.id ?? p.name} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-fg">{p.name}</span>
                      <Badge tone="gray">{typeLabel[p.type]}</Badge>
                      {(p.webhooks?.length ?? 0) > 0 && <Badge tone="gray">{p.webhooks!.length} {p.webhooks!.length === 1 ? "webhook" : "webhooks"}</Badge>}
                    </div>
                    <div className="mt-1 text-xs text-fg-subtle">
                      {provSummary(p)}
                      {provSummary(p) && " · "}Lifetime: {durationsSummary(p)}
                      {p.claims?.ssh?.enabled && " · SSH"}
                    </div>
                    {p.type === "ACME" && (
                      <div className="mt-2">
                        <CopyValue value={`${ca.url}/acme/${encodeURIComponent(p.name)}/directory`} />
                      </div>
                    )}
                  </div>
                  {canEdit && (
                    <div className="flex gap-2">
                      <Button size="sm" variant="secondary" onClick={() => setHooksFor(p.name)}>
                        Webhooks
                      </Button>
                      <Button size="sm" variant="secondary" onClick={() => setEditing(p)}>
                        Edit
                      </Button>
                      <Button size="sm" variant="danger-subtle" onClick={() => setDeleting(p.name)}>
                        Delete
                      </Button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </Card>
        )}
      </div>

      {editing && (
        <ProvisionerModal
          ca={ca}
          initial={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onCreated={(name, password) => setCreated({ name, password })}
        />
      )}
      {hooksFor && <WebhooksModal ca={ca} provName={hooksFor} onClose={() => setHooksFor(null)} />}
      <Modal
        open={deleting !== null}
        title="Delete provisioner"
        onClose={() => {
          setDeleting(null);
          del.reset();
        }}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDeleting(null)}>
              Cancel
            </Button>
            <Button variant="danger" loading={del.isPending} onClick={() => deleting && del.mutate(deleting)}>
              Delete
            </Button>
          </>
        }
      >
        {del.isError && <Alert>{errorMessage(del.error)}</Alert>}
        <p>
          Delete provisioner <strong className="text-fg">{deleting}</strong>? Clients that use it will no longer receive
          certificates and can no longer renew existing ones.
        </p>
      </Modal>
    </RequireRunning>
  );
}

interface ProvForm {
  type: ProvisionerType;
  name: string;
  jwkPassword: string;
  defaultDur: string;
  minDur: string;
  maxDur: string;
  disableRenewal: boolean;
  allowRenewalAfterExpiry: boolean;
  acmeChallenges: string[];
  acmeForceCn: boolean;
  oidcClientId: string;
  oidcClientSecret: string;
  oidcEndpoint: string;
  oidcAdmins: string;
  oidcDomains: string;
  oidcGroups: string;
  oidcTenantId: string;
  oidcUsernameClaim: string;
  oidcReserved: string;
  x5cRoots: string;
  sshEnabled: boolean;
  sshUserDefault: string;
  sshUserMax: string;
  sshHostDefault: string;
  sshHostMax: string;
}

function toForm(p: LinkedProvisioner | null): ProvForm {
  const d = p?.details ?? {};
  const dur = p?.claims?.x509?.durations ?? {};
  return {
    type: p?.type ?? "JWK",
    name: p?.name ?? "",
    jwkPassword: "",
    defaultDur: dur.default ?? "",
    minDur: dur.min ?? "",
    maxDur: dur.max ?? "",
    disableRenewal: !!p?.claims?.disableRenewal,
    allowRenewalAfterExpiry: !!p?.claims?.allowRenewalAfterExpiry,
    acmeChallenges: d.ACME?.challenges?.length ? d.ACME.challenges : ["HTTP_01", "DNS_01", "TLS_ALPN_01"],
    acmeForceCn: !!d.ACME?.forceCn,
    oidcClientId: d.OIDC?.clientId ?? "",
    oidcClientSecret: d.OIDC?.clientSecret ?? "",
    oidcEndpoint: d.OIDC?.configurationEndpoint ?? "",
    oidcAdmins: lines(d.OIDC?.admins),
    oidcDomains: lines(d.OIDC?.domains),
    oidcGroups: lines(d.OIDC?.groups),
    oidcTenantId: d.OIDC?.tenantId ?? "",
    oidcUsernameClaim: d.OIDC?.usernameClaim ?? "",
    oidcReserved: lines(d.OIDC?.reservedUsernames),
    x5cRoots: (d.X5C?.roots ?? []).map(b64decode).join("\n"),
    sshEnabled: !!p?.claims?.ssh?.enabled,
    sshUserDefault: p?.claims?.ssh?.userDurations?.default ?? "",
    sshUserMax: p?.claims?.ssh?.userDurations?.max ?? "",
    sshHostDefault: p?.claims?.ssh?.hostDurations?.default ?? "",
    sshHostMax: p?.claims?.ssh?.hostDurations?.max ?? "",
  };
}

/** Applies the form values to the linkedca object; all other fields are preserved. */
function fromForm(f: ProvForm, base: LinkedProvisioner | null): LinkedProvisioner {
  const p: LinkedProvisioner = base ? structuredClone(base) : { type: f.type, name: f.name };
  p.name = f.name.trim();
  const claims = { ...(p.claims ?? {}) };
  const durations = { default: f.defaultDur.trim() || undefined, min: f.minDur.trim() || undefined, max: f.maxDur.trim() || undefined };
  claims.x509 = { ...(claims.x509 ?? {}), enabled: true, durations };
  claims.disableRenewal = f.disableRenewal || undefined;
  claims.allowRenewalAfterExpiry = f.allowRenewalAfterExpiry || undefined;
  if (sshTypes.includes(f.type) && (f.sshEnabled || claims.ssh)) {
    const durs = (def: string, mx: string, old?: { min?: string }) => {
      const v = { default: def.trim() || undefined, min: old?.min, max: mx.trim() || undefined };
      return v.default || v.min || v.max ? v : undefined;
    };
    claims.ssh = {
      ...(claims.ssh ?? {}),
      enabled: f.sshEnabled,
      userDurations: durs(f.sshUserDefault, f.sshUserMax, claims.ssh?.userDurations),
      hostDurations: durs(f.sshHostDefault, f.sshHostMax, claims.ssh?.hostDurations),
    };
  }
  p.claims = claims;
  const details = { ...(p.details ?? {}) };
  switch (f.type) {
    case "ACME":
      details.ACME = { ...(details.ACME ?? {}), challenges: f.acmeChallenges, forceCn: f.acmeForceCn, requireEab: false };
      break;
    case "OIDC":
      details.OIDC = {
        ...(details.OIDC ?? {}),
        clientId: f.oidcClientId.trim(),
        clientSecret: f.oidcClientSecret,
        configurationEndpoint: f.oidcEndpoint.trim(),
        admins: parseLines(f.oidcAdmins),
        domains: parseLines(f.oidcDomains),
        groups: parseLines(f.oidcGroups),
        tenantId: f.oidcTenantId.trim() || undefined,
        usernameClaim: f.oidcUsernameClaim.trim() || undefined,
        reservedUsernames: parseLines(f.oidcReserved),
      };
      break;
    case "X5C":
      details.X5C = { roots: f.x5cRoots.trim() ? [b64encode(f.x5cRoots.trim() + "\n")] : [] };
      break;
    case "SSHPOP":
      details.SSHPOP = details.SSHPOP ?? {};
      break;
  }
  if (f.type !== "JWK" || base) p.details = details;
  return p;
}

function ProvisionerModal({
  ca,
  initial,
  onClose,
  onCreated,
}: {
  ca: CA;
  initial: LinkedProvisioner | null;
  onClose: () => void;
  onCreated: (name: string, password?: string) => void;
}) {
  const qc = useQueryClient();
  const isNew = initial === null;
  const [f, setF] = useState<ProvForm>(() => toForm(initial));
  const [advanced, setAdvanced] = useState(false);
  const [json, setJson] = useState(() => JSON.stringify(initial ?? fromForm(toForm(null), null), null, 2));
  const set = <K extends keyof ProvForm>(k: K, v: ProvForm[K]) => setF((s) => ({ ...s, [k]: v }));

  const save = useMutation({
    mutationFn: async () => {
      let p: LinkedProvisioner;
      if (advanced) {
        try {
          p = JSON.parse(json) as LinkedProvisioner;
        } catch (e) {
          throw new Error(`Invalid JSON: ${(e as Error).message}`);
        }
      } else {
        p = fromForm(f, initial);
      }
      if (isNew) {
        return api.post<{ provisioner: ProvisionerView; jwkPassword?: string }>(`/cas/${ca.id}/provisioners`, {
          provisioner: p,
          jwkPassword: f.type === "JWK" ? f.jwkPassword : "",
        });
      }
      return api.put<{ provisioner: ProvisionerView }>(`/cas/${ca.id}/provisioners/${encodeURIComponent(initial.name)}`, { provisioner: p });
    },
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: provKey(ca.id) });
      if (isNew) onCreated(res.provisioner.provisioner.name, (res as { jwkPassword?: string }).jwkPassword);
      onClose();
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    save.mutate();
  }

  return (
    <Modal
      open
      wide
      title={isNew ? "Create provisioner" : `Edit provisioner “${initial.name}”`}
      onClose={onClose}
      footer={
        <>
          <Button
            variant="ghost"
            className="mr-auto"
            onClick={() => {
              if (!advanced) setJson(JSON.stringify(fromForm(f, initial), null, 2));
              setAdvanced(!advanced);
            }}
          >
            {advanced ? "Form" : "Advanced (JSON)"}
          </Button>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="prov-form" loading={save.isPending}>
            {isNew ? "Create" : "Save"}
          </Button>
        </>
      }
    >
      <form id="prov-form" onSubmit={submit} className="space-y-4">
        {save.isError && <Alert>{errorMessage(save.error)}</Alert>}
        {advanced ? (
          <>
            <p className="text-xs text-fg-subtle">
              Provisioner as JSON, in the same structure as in step-ca (linkedca). Secrets appear as “********” and remain unchanged when you save.
            </p>
            <TextArea label="Provisioner (JSON)" rows={18} spellCheck={false} value={json} onChange={(e) => setJson(e.target.value)} />
          </>
        ) : (
          <>
            <div className="grid gap-4 sm:grid-cols-2">
              <Select label="Type" value={f.type} disabled={!isNew} onChange={(e) => set("type", e.target.value as ProvisionerType)}>
                {provisionerTypes.map((t) => (
                  <option key={t} value={t}>
                    {typeLabel[t]}
                  </option>
                ))}
              </Select>
              <TextInput label="Name" required value={f.name} onChange={(e) => set("name", e.target.value)} />
            </div>
            {typeHelp[f.type] && <p className="-mt-2 text-xs text-fg-subtle">{typeHelp[f.type]}</p>}

            {f.type === "JWK" && isNew && (
              <TextInput
                label="Password for the key (optional)"
                type="password"
                autoComplete="new-password"
                value={f.jwkPassword}
                onChange={(e) => set("jwkPassword", e.target.value)}
                hint="At least 12 characters. Leave empty to generate a secure password. It is shown once after creation."
              />
            )}

            {f.type === "ACME" && (
              <fieldset className="space-y-2">
                <legend className="text-[13px] font-medium text-fg">Allowed challenges</legend>
                <div className="flex flex-wrap gap-x-6 gap-y-2">
                  {challenges.map(([v, label]) => (
                    <Checkbox
                      key={v}
                      label={label}
                      checked={f.acmeChallenges.includes(v)}
                      onChange={(e) =>
                        set("acmeChallenges", e.target.checked ? [...f.acmeChallenges, v] : f.acmeChallenges.filter((x) => x !== v))
                      }
                    />
                  ))}
                </div>
                <Checkbox
                  label="Enforce common name"
                  description="Additionally sets the first DNS name as the common name."
                  checked={f.acmeForceCn}
                  onChange={(e) => set("acmeForceCn", e.target.checked)}
                />
              </fieldset>
            )}

            {f.type === "OIDC" && (
              <div className="grid gap-4 sm:grid-cols-2">
                <TextInput label="Client ID" required value={f.oidcClientId} onChange={(e) => set("oidcClientId", e.target.value)} />
                <TextInput
                  label="Client secret"
                  type="password"
                  autoComplete="off"
                  value={f.oidcClientSecret}
                  onChange={(e) => set("oidcClientSecret", e.target.value)}
                  hint={`${isNew ? "" : "“********” = unchanged. "}Not secret: the step CLI loads it from the CA without authentication. Create a dedicated client for this.`}
                />
                <div className="sm:col-span-2">
                  <TextInput
                    label="Discovery URL"
                    required
                    type="url"
                    placeholder="https://login.example.com/.well-known/openid-configuration"
                    value={f.oidcEndpoint}
                    onChange={(e) => set("oidcEndpoint", e.target.value)}
                    hint="The CA fetches this URL when you save; it must be reachable from the CA."
                  />
                </div>
                <TextArea label="Allowed domains" rows={3} value={f.oidcDomains} onChange={(e) => set("oidcDomains", e.target.value)} hint="One per line. Empty = all." />
                <TextArea label="Allowed groups" rows={3} value={f.oidcGroups} onChange={(e) => set("oidcGroups", e.target.value)} hint="One per line." />
                <TextArea
                  label="Admins (email addresses or groups)"
                  rows={3}
                  value={f.oidcAdmins}
                  onChange={(e) => set("oidcAdmins", e.target.value)}
                  hint="May request certificates for any name."
                />
                <TextInput label="Tenant ID (Entra ID, optional)" value={f.oidcTenantId} onChange={(e) => set("oidcTenantId", e.target.value)} />
              </div>
            )}

            {f.type === "X5C" && (
              <TextArea
                label="Trusted root certificates (PEM)"
                rows={8}
                required
                spellCheck={false}
                value={f.x5cRoots}
                onChange={(e) => set("x5cRoots", e.target.value)}
              />
            )}

            <fieldset className="space-y-3 rounded-md p-4 ring-1 ring-line ring-inset">
              <legend className="px-1 text-[13px] font-medium text-fg">{f.type === "SSHPOP" ? "Renewal" : "Certificate lifetimes"}</legend>
              {f.type !== "SSHPOP" && (
                <>
                  <div className="grid gap-4 sm:grid-cols-3">
                    <TextInput label="Minimum" placeholder="CA default" value={f.minDur} onChange={(e) => set("minDur", e.target.value)} />
                    <TextInput label="Default" placeholder="CA default" value={f.defaultDur} onChange={(e) => set("defaultDur", e.target.value)} />
                    <TextInput label="Maximum" placeholder="CA default" value={f.maxDur} onChange={(e) => set("maxDur", e.target.value)} />
                  </div>
                  <p className="text-xs text-fg-subtle">Go duration, e.g. 24h or 720h. Empty = CA setting.</p>
                </>
              )}
              <div className="flex flex-wrap gap-x-6 gap-y-2">
                <Checkbox label="Disable renewal" checked={f.disableRenewal} onChange={(e) => set("disableRenewal", e.target.checked)} />
                <Checkbox label="Allow renewal after expiry" checked={f.allowRenewalAfterExpiry} onChange={(e) => set("allowRenewalAfterExpiry", e.target.checked)} />
              </div>
            </fieldset>

            {sshTypes.includes(f.type) && (
              <fieldset className="space-y-3 rounded-md p-4 ring-1 ring-line ring-inset">
                <legend className="px-1 text-[13px] font-medium text-fg">SSH</legend>
                <Checkbox
                  label="Allow SSH certificates"
                  description={
                    f.type === "OIDC"
                      ? "Users get a certificate for their name with “step ssh login”. Only takes effect if SSH is enabled for the CA."
                      : "Only takes effect if SSH is enabled for the CA (“SSH” tab)."
                  }
                  checked={f.sshEnabled}
                  onChange={(e) => set("sshEnabled", e.target.checked)}
                />
                {f.sshEnabled && f.type === "OIDC" && (
                  <div className="grid gap-4 sm:grid-cols-2">
                    <TextInput
                      label="Field for the username"
                      placeholder="from the email address"
                      value={f.oidcUsernameClaim}
                      onChange={(e) => set("oidcUsernameClaim", e.target.value)}
                      hint="For Keycloak: preferred_username. Empty = derived from the email address."
                    />
                    <TextArea
                      label="Reserved usernames"
                      rows={2}
                      value={f.oidcReserved}
                      onChange={(e) => set("oidcReserved", e.target.value)}
                      hint="One per line: local accounts that nobody can obtain by signing in. root and system accounts are always blocked."
                    />
                  </div>
                )}
                {f.sshEnabled && (
                  <>
                    <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                      <TextInput label="Users: default" placeholder="16h" value={f.sshUserDefault} onChange={(e) => set("sshUserDefault", e.target.value)} />
                      <TextInput label="Users: maximum" placeholder="24h" value={f.sshUserMax} onChange={(e) => set("sshUserMax", e.target.value)} />
                      <TextInput label="Hosts: default" placeholder="720h" value={f.sshHostDefault} onChange={(e) => set("sshHostDefault", e.target.value)} />
                      <TextInput label="Hosts: maximum" placeholder="720h" value={f.sshHostMax} onChange={(e) => set("sshHostMax", e.target.value)} />
                    </div>
                    <p className="text-xs text-fg-subtle">Go duration. Empty = default (users 16h, max. 24h; hosts 30 days).</p>
                  </>
                )}
              </fieldset>
            )}
          </>
        )}
      </form>
    </Modal>
  );
}

// ---- Webhooks ----------------------------------------------------------------

function WebhooksModal({ ca, provName, onClose }: { ca: CA; provName: string; onClose: () => void }) {
  const qc = useQueryClient();
  const provs = useQuery({
    queryKey: provKey(ca.id),
    queryFn: () => api.get<{ items: ProvisionerView[] }>(`/cas/${ca.id}/provisioners`).then((r) => r.items),
  });
  const hooks = provs.data?.find((p) => p.provisioner.name === provName)?.provisioner.webhooks ?? [];
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [auth, setAuth] = useState<"none" | "bearer" | "basic">("none");
  const [token, setToken] = useState("");
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const base = `/cas/${ca.id}/provisioners/${encodeURIComponent(provName)}/webhooks`;

  const create = useMutation({
    mutationFn: () => {
      const wh: LinkedWebhook = { name: name.trim(), url: url.trim(), kind: "AUTHORIZING", certType: "X509" };
      if (auth === "bearer") wh.bearerToken = { bearerToken: token };
      if (auth === "basic") wh.basicAuth = { username: user, password: pass };
      return api.post<{ webhook: LinkedWebhook }>(base, { webhook: wh });
    },
    onSuccess: (res) => {
      setSecret(res.webhook.secret ?? null);
      setName("");
      setUrl("");
      setToken("");
      setPass("");
      void qc.invalidateQueries({ queryKey: provKey(ca.id) });
    },
  });
  const del = useMutation({
    mutationFn: (wh: string) => api.del(`${base}/${encodeURIComponent(wh)}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: provKey(ca.id) }),
  });

  return (
    <Modal open wide title={`Webhooks for “${provName}”`} onClose={onClose} footer={<Button onClick={onClose}>Close</Button>}>
      <p className="text-xs text-fg-subtle">
        The CA asks all webhooks before issuing any certificate; it is only issued if every one of them agrees. If a service is unreachable, the
        request is rejected. Renewals do not trigger webhooks. Every request is signed with the webhook secret.
      </p>
      {secret && (
        <Alert tone="success">
          Webhook created. Secret (base64) – shown only once:
          <div className="mt-2">
            <CopyValue value={secret} />
          </div>
        </Alert>
      )}
      {(del.isError || create.isError) && <Alert>{errorMessage(del.error ?? create.error)}</Alert>}
      {hooks.length > 0 ? (
        <ul className="divide-y divide-line rounded-md border border-line">
          {hooks.map((h) => (
            <li key={h.name} className="flex items-center justify-between gap-3 px-3 py-2">
              <div className="min-w-0">
                <div className="font-medium text-fg">
                  {h.name} <Badge tone="gray">Authorizing</Badge>
                </div>
                <div className="truncate font-mono text-xs text-fg-subtle">{h.url}</div>
              </div>
              <Button size="sm" variant="danger-subtle" loading={del.isPending && del.variables === h.name} onClick={() => del.mutate(h.name)}>
                Delete
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-fg-subtle">No webhooks yet.</p>
      )}
      <form
        className="space-y-3 rounded-md border border-line bg-subtle/40 p-4"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <div className="text-sm font-medium text-fg">Add webhook</div>
        <div className="grid gap-3 sm:grid-cols-2">
          <TextInput label="Name" required value={name} onChange={(e) => setName(e.target.value)} />
          <div className="sm:col-span-2">
            <TextInput label="URL" type="url" required value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" />
          </div>
          <Select label="Authentication" value={auth} onChange={(e) => setAuth(e.target.value as typeof auth)}>
            <option value="none">None (signature only)</option>
            <option value="bearer">Bearer token</option>
            <option value="basic">Basic auth</option>
          </Select>
          {auth === "bearer" && <TextInput label="Token" type="password" autoComplete="off" required value={token} onChange={(e) => setToken(e.target.value)} />}
          {auth === "basic" && (
            <>
              <TextInput label="Username" required value={user} onChange={(e) => setUser(e.target.value)} />
              <TextInput label="Password" type="password" autoComplete="off" required value={pass} onChange={(e) => setPass(e.target.value)} />
            </>
          )}
        </div>
        <div className="flex justify-end">
          <Button type="submit" loading={create.isPending}>
            Add
          </Button>
        </div>
      </form>
    </Modal>
  );
}

// =============================================================================
// Policy
// =============================================================================

const nameFields: { key: keyof X509Names; label: string; hint: string }[] = [
  { key: "dns", label: "DNS names", hint: "e.g. *.internal.example.com or .example.com" },
  { key: "ips", label: "IP addresses / networks", hint: "e.g. 10.0.0.0/8" },
  { key: "emails", label: "Email addresses", hint: "e.g. @example.com" },
  { key: "uris", label: "URI domains", hint: "e.g. *.example.com" },
  { key: "commonNames", label: "Common names", hint: "exact values" },
];

const sshPolicies = [
  {
    kind: "user",
    title: "SSH users",
    fields: [
      { key: "principals", label: "Principals (usernames)", hint: "exact names; * allows all" },
      { key: "emails", label: "Email addresses", hint: "e.g. @example.com" },
    ],
  },
  {
    kind: "host",
    title: "SSH hosts",
    fields: [
      { key: "dns", label: "DNS names", hint: "e.g. *.internal.example.com" },
      { key: "ips", label: "IP addresses / networks", hint: "e.g. 10.0.0.0/8" },
      { key: "principals", label: "Other principals", hint: "exact names" },
    ],
  },
] as const;

type SshForm = Record<string, string>;

const toSsh = (ssh: LinkedPolicy["ssh"]): SshForm =>
  Object.fromEntries(
    sshPolicies.flatMap(({ kind, fields }) =>
      (["allow", "deny"] as const).flatMap((list) => fields.map((f) => [`${kind}.${list}.${f.key}`, lines((ssh?.[kind]?.[list] as SshNames | undefined)?.[f.key])])),
    ),
  );

const fromSsh = (form: SshForm): LinkedPolicy["ssh"] => {
  const out: NonNullable<LinkedPolicy["ssh"]> = {};
  for (const { kind, fields } of sshPolicies) {
    for (const list of ["allow", "deny"] as const) {
      for (const f of fields) {
        const v = parseLines(form[`${kind}.${list}.${f.key}`]);
        if (v.length) ((out[kind] ??= {})[list] ??= {})[f.key] = v;
      }
    }
  }
  return Object.keys(out).length ? out : undefined;
};

type NamesForm = Record<keyof X509Names, string>;

const toNames = (n?: X509Names): NamesForm => ({
  dns: lines(n?.dns),
  ips: lines(n?.ips),
  emails: lines(n?.emails),
  uris: lines(n?.uris),
  commonNames: lines(n?.commonNames),
});

const fromNames = (n: NamesForm): X509Names | undefined => {
  const out: X509Names = {};
  let any = false;
  for (const f of nameFields) {
    const v = parseLines(n[f.key]);
    if (v.length) {
      out[f.key] = v;
      any = true;
    }
  }
  return any ? out : undefined;
};

export function PolicyTab({ ca }: { ca: CA }) {
  const canEdit = useCanEdit(ca);
  const q = useQuery({
    queryKey: policyKey(ca.id),
    queryFn: () => api.get<{ policy: LinkedPolicy | null }>(`/cas/${ca.id}/policy`).then((r) => r.policy),
    retry: false,
  });
  // The message lives here because the form is rebuilt after saving.
  const [msg, setMsg] = useState<PolicyMsg>(null);
  return (
    <RequireRunning ca={ca} error={q.error}>
      {q.isPending ? (
        <Loading />
      ) : (
        <PolicyForm key={JSON.stringify(q.data)} ca={ca} policy={q.data ?? null} canEdit={canEdit} msg={msg} setMsg={setMsg} />
      )}
    </RequireRunning>
  );
}

type PolicyMsg = { tone: "success" | "error"; text: string } | null;

function PolicyForm({
  ca,
  policy,
  canEdit,
  msg,
  setMsg,
}: {
  ca: CA;
  policy: LinkedPolicy | null;
  canEdit: boolean;
  msg: PolicyMsg;
  setMsg: (m: PolicyMsg) => void;
}) {
  const qc = useQueryClient();
  const sshInfo = useQuery({ queryKey: [...casKey, "ssh", ca.id], queryFn: () => api.get<SSHInfo>(`/cas/${ca.id}/ssh`) });
  const showSsh = !!policy?.ssh || !!sshInfo.data?.enabled;
  const [allow, setAllow] = useState<NamesForm>(toNames(policy?.x509?.allow));
  const [deny, setDeny] = useState<NamesForm>(toNames(policy?.x509?.deny));
  const [wildcards, setWildcards] = useState(!!policy?.x509?.allowWildcardNames);
  const [ssh, setSsh] = useState<SshForm>(() => toSsh(policy?.ssh));

  const save = useMutation({
    mutationFn: () => {
      const p: LinkedPolicy = { ...(policy ?? {}), x509: { allow: fromNames(allow), deny: fromNames(deny), allowWildcardNames: wildcards || undefined }, ssh: fromSsh(ssh) };
      return api.put<{ policy: LinkedPolicy }>(`/cas/${ca.id}/policy`, { policy: p });
    },
    onMutate: () => setMsg(null),
    onSuccess: (res) => {
      qc.setQueryData(policyKey(ca.id), res.policy);
      setMsg({ tone: "success", text: "Policy saved. It applies to new certificates immediately." });
    },
    onError: (e) => setMsg({ tone: "error", text: errorMessage(e) }),
  });
  const remove = useMutation({
    mutationFn: () => api.del(`/cas/${ca.id}/policy`),
    onMutate: () => setMsg(null),
    onSuccess: () => {
      qc.setQueryData(policyKey(ca.id), null);
      setMsg({ tone: "success", text: "Policy removed." });
    },
    onError: (e) => setMsg({ tone: "error", text: errorMessage(e) }),
  });

  const column = (title: string, description: string, state: NamesForm, setState: (n: NamesForm) => void) => (
    <Card>
      <CardHeader title={title} description={description} />
      <fieldset disabled={!canEdit} className="space-y-4 p-4">
        {nameFields.map((f) => (
          <TextArea
            key={f.key}
            label={f.label}
            rows={2}
            hint={f.hint}
            value={state[f.key]}
            onChange={(e) => setState({ ...state, [f.key]: e.target.value })}
          />
        ))}
      </fieldset>
    </Card>
  );

  return (
    <div className="space-y-4">
      <Alert tone="info">
        The CA-wide X.509 policy restricts the names for which certificates are issued – regardless of the provisioner. If an allow list
        is set, everything else is denied; deny rules take precedence. It also applies to certificates issued here in the web
        interface.
      </Alert>
      {msg && <Alert tone={msg.tone}>{msg.text}</Alert>}
      {!policy && <p className="text-sm text-fg-subtle">No policy is currently set – all names are allowed.</p>}
      <div className="grid gap-4 lg:grid-cols-2">
        {column("Allowed", "If a list is set, everything else is denied.", allow, setAllow)}
        {column("Denied", "Deny rules take precedence over allow rules.", deny, setDeny)}
      </div>
      <Checkbox label="Allow wildcard names" description="e.g. *.example.com in the certificate" checked={wildcards} disabled={!canEdit} onChange={(e) => setWildcards(e.target.checked)} />
      {showSsh && (
        <>
          <Alert tone="info">
            Rules for SSH certificates. If there are rules only for users or only for hosts, certificates of the other kind are denied entirely.
          </Alert>
          <div className="grid gap-4 lg:grid-cols-2">
            {sshPolicies.map(({ kind, title, fields }) => (
              <Card key={kind}>
                <CardHeader title={title} />
                <fieldset disabled={!canEdit} className="space-y-4 p-4">
                  {(["allow", "deny"] as const).flatMap((list) =>
                    fields.map((f) => {
                      const key = `${kind}.${list}.${f.key}`;
                      return (
                        <TextArea
                          key={key}
                          label={`${list === "allow" ? "Allowed" : "Denied"}: ${f.label}`}
                          rows={2}
                          hint={f.hint}
                          value={ssh[key]}
                          onChange={(e) => setSsh({ ...ssh, [key]: e.target.value })}
                        />
                      );
                    }),
                  )}
                </fieldset>
              </Card>
            ))}
          </div>
        </>
      )}
      {canEdit && (
        <div className="flex justify-end gap-2 border-t border-line pt-4">
          {policy && (
            <Button variant="danger-subtle" className="mr-auto" loading={remove.isPending} onClick={() => remove.mutate()}>
              Remove policy
            </Button>
          )}
          <Button loading={save.isPending} onClick={() => save.mutate()}>
            Save
          </Button>
        </div>
      )}
    </div>
  );
}
