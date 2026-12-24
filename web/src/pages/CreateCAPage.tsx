import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router";
import { api, errorMessage, keyTypeLabel, type CA, type CADefaults, type RootMode } from "../api";
import { Alert, Button, Card, Checkbox, Loading, PageHeader, Section, Select, TextArea, TextInput, buttonClass, cx } from "../components/ui";
import { casKey } from "./CAsPage";
import { useNodes } from "./NodesPage";

interface FormState {
  name: string;
  description: string;
  organization: string;
  country: string;
  dnsNames: string;
  port: string;
  keyType: string;
  rootValidityDays: number;
  intermediateValidityDays: number;
  defaultCertHours: number;
  maxCertHours: number;
  rootMode: RootMode;
  rootCertPem: string;
  rootKeyPem: string;
  rootKeyPassword: string;
  intermediateCertPem: string;
  intermediateKeyPem: string;
  intermediateKeyPassword: string;
  acme: boolean;
  ssh: boolean;
  autostart: boolean;
  startNow: boolean;
}

const initial: FormState = {
  name: "",
  description: "",
  organization: "",
  country: "",
  dnsNames: "",
  port: "",
  keyType: "EC-P384",
  rootValidityDays: 3650,
  intermediateValidityDays: 1825,
  defaultCertHours: 24,
  maxCertHours: 2160,
  rootMode: "generate",
  rootCertPem: "",
  rootKeyPem: "",
  rootKeyPassword: "",
  intermediateCertPem: "",
  intermediateKeyPem: "",
  intermediateKeyPassword: "",
  acme: true,
  ssh: true,
  autostart: true,
  startNow: true,
};

const rootModes: { value: RootMode; title: string; text: string }[] = [
  { value: "generate", title: "Generate new root", text: "A new root and intermediate CA are generated. The root key is stored encrypted." },
  {
    value: "import-root",
    title: "Use existing root",
    text: "An existing root signs a new intermediate CA. The root key is only used for this and is not stored.",
  },
  {
    value: "import-intermediate",
    title: "Import existing CA",
    text: "Import the root certificate as well as the intermediate certificate and key of an existing CA.",
  },
];

function PemField({
  label,
  value,
  onChange,
  hint,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  hint?: string;
}) {
  async function onFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (f) onChange(await f.text());
    e.target.value = "";
  }
  return (
    <div className="space-y-1.5">
      <TextArea
        label={label}
        hint={hint}
        rows={5}
        spellCheck={false}
        placeholder="-----BEGIN …-----"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      <label className={buttonClass("secondary", "sm", "cursor-pointer")}>
        Choose file …
        <input type="file" accept=".pem,.crt,.cer,.key,text/plain" className="sr-only" onChange={(e) => void onFile(e)} />
      </label>
    </div>
  );
}

export default function CreateCAPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [f, setF] = useState<FormState>(initial);
  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setF((s) => ({ ...s, [k]: v }));

  // Only offer a choice if there are CA servers besides the local one.
  const nodes = useNodes().data ?? [];
  const [node, setNode] = useState("local");
  const nodeQuery = node === "local" ? "" : `?node=${encodeURIComponent(node)}`;

  const defaults = useQuery({
    queryKey: ["cas", "defaults", node],
    queryFn: () => api.get<CADefaults>(`/cas/defaults${nodeQuery}`),
    staleTime: 0,
    placeholderData: keepPreviousData,
  });
  useEffect(() => {
    if (defaults.data && !defaults.isPlaceholderData) {
      setF((s) => ({
        ...s,
        dnsNames: s.dnsNames || defaults.data.dnsNames.join(", "),
        port: s.port || (defaults.data.port ? String(defaults.data.port) : ""),
      }));
    }
  }, [defaults.data, defaults.isPlaceholderData]);

  /** Suggestions belong to the CA server; the user's own input is kept when switching. */
  function selectNode(id: string) {
    const d = defaults.data;
    setNode(id);
    setF((s) => ({
      ...s,
      dnsNames: s.dnsNames === d?.dnsNames.join(", ") ? "" : s.dnsNames,
      port: s.port === String(d?.port) ? "" : s.port,
    }));
  }

  const create = useMutation({
    mutationFn: () =>
      api.post<{ ca: CA; startError?: string }>(`/cas${nodeQuery}`, {
        ...f,
        dnsNames: f.dnsNames
          .split(/[\s,;]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        port: f.port ? Number(f.port) : 0,
      }),
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: casKey });
      navigate(`/cas/${res.ca.id}`, { state: { startError: res.startError, created: true } });
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    create.mutate();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  if (defaults.isPending) return <Loading />;

  const portRange = defaults.data ? `${defaults.data.portMin}–${defaults.data.portMax}` : "";
  const generatesIntermediate = f.rootMode !== "import-intermediate";

  return (
    <>
      <PageHeader
        back={{ to: "/cas", label: "Certificate authorities" }}
        title="Create CA"
        description="Creates a new CA with its own root and/or intermediate certificate."
      />
      <form onSubmit={submit}>
        <Card className="p-5">
          {create.isError && (
            <div className="mb-6">
              <Alert>{errorMessage(create.error)}</Alert>
            </div>
          )}
          {defaults.isError && (
            <div className="mb-6">
              <Alert>{errorMessage(defaults.error)}</Alert>
            </div>
          )}

          <Section title="General" description="The name appears in the certificates as “<Name> Root CA” and “<Name> Intermediate CA”.">
            <TextInput label="Name" required maxLength={64} value={f.name} onChange={(e) => set("name", e.target.value)} placeholder="e.g. Internal" />
            {nodes.length > 1 && (
              <Select
                label="CA server"
                value={node}
                onChange={(e) => selectNode(e.target.value)}
                hint="The CA runs on this machine; its keys stay there. It can be moved later."
              >
                {nodes.map((n) => (
                  <option key={n.id} value={n.id} disabled={!n.online}>
                    {n.name}
                    {n.local ? " (on CA Manager)" : n.online ? ` (${n.address})` : " – unreachable"}
                  </option>
                ))}
              </Select>
            )}
            <TextInput label="Description (optional)" maxLength={500} value={f.description} onChange={(e) => set("description", e.target.value)} />
            <div className="grid gap-4 sm:grid-cols-[1fr_8rem]">
              <TextInput label="Organization (optional)" value={f.organization} onChange={(e) => set("organization", e.target.value)} />
              <TextInput label="Country (optional)" maxLength={2} value={f.country} onChange={(e) => set("country", e.target.value.toUpperCase())} placeholder="US" />
            </div>
          </Section>

          <Section title="Network" description="The CA is reachable under these names. The first name forms the CA URL.">
            <TextInput
              label="DNS names and IP addresses"
              required
              value={f.dnsNames}
              onChange={(e) => set("dnsNames", e.target.value)}
              hint="Separate multiple entries with commas, e.g. ca.example.internal, 10.0.0.5"
            />
            <TextInput
              label="Port"
              type="number"
              min={1024}
              max={65535}
              value={f.port}
              onChange={(e) => set("port", e.target.value)}
              hint={`Leave empty to assign one automatically. With Docker, ports ${portRange} are published.`}
            />
          </Section>

          <Section title="Root CA" description="Where the certificate chain of the new CA comes from.">
            <div className="space-y-2">
              {rootModes.map((m) => (
                <label
                  key={m.value}
                  className={cx(
                    "flex cursor-pointer gap-3 rounded-md border px-3 py-2.5 transition-colors",
                    f.rootMode === m.value ? "border-fg bg-subtle/60" : "border-line hover:bg-subtle/60",
                  )}
                >
                  <input
                    type="radio"
                    name="rootMode"
                    value={m.value}
                    checked={f.rootMode === m.value}
                    onChange={() => set("rootMode", m.value)}
                    className="mt-0.5 accent-primary"
                  />
                  <span className="text-sm">
                    <span className="font-medium text-fg">{m.title}</span>
                    <span className="block text-[13px] text-fg-subtle">{m.text}</span>
                  </span>
                </label>
              ))}
            </div>

            {f.rootMode !== "generate" && (
              <PemField label="Root certificate (PEM)" value={f.rootCertPem} onChange={(v) => set("rootCertPem", v)} />
            )}
            {f.rootMode === "import-root" && (
              <>
                <PemField
                  label="Root key (PEM)"
                  value={f.rootKeyPem}
                  onChange={(v) => set("rootKeyPem", v)}
                  hint="Only used to sign the intermediate CA and not stored."
                />
                <TextInput
                  label="Root key password (if encrypted)"
                  type="password"
                  autoComplete="off"
                  value={f.rootKeyPassword}
                  onChange={(e) => set("rootKeyPassword", e.target.value)}
                />
              </>
            )}
            {f.rootMode === "import-intermediate" && (
              <>
                <PemField label="Intermediate certificate (PEM)" value={f.intermediateCertPem} onChange={(v) => set("intermediateCertPem", v)} />
                <PemField label="Intermediate key (PEM)" value={f.intermediateKeyPem} onChange={(v) => set("intermediateKeyPem", v)} />
                <TextInput
                  label="Intermediate key password (if encrypted)"
                  type="password"
                  autoComplete="off"
                  value={f.intermediateKeyPassword}
                  onChange={(e) => set("intermediateKeyPassword", e.target.value)}
                />
              </>
            )}
          </Section>

          <Section title="Keys and lifetimes" description="Lifetimes of the CA certificates and the issued certificates.">
            {generatesIntermediate && (
              <Select label="Key type" value={f.keyType} onChange={(e) => set("keyType", e.target.value)}>
                {(defaults.data?.keyTypes ?? Object.keys(keyTypeLabel)).map((k) => (
                  <option key={k} value={k}>
                    {keyTypeLabel[k] ?? k}
                  </option>
                ))}
              </Select>
            )}
            <div className="grid gap-4 sm:grid-cols-2">
              {f.rootMode === "generate" && (
                <TextInput
                  label="Root lifetime (days)"
                  type="number"
                  min={1}
                  value={f.rootValidityDays}
                  onChange={(e) => set("rootValidityDays", Number(e.target.value))}
                  hint={`≈ ${(f.rootValidityDays / 365).toFixed(1)} years`}
                />
              )}
              {generatesIntermediate && (
                <TextInput
                  label="Intermediate lifetime (days)"
                  type="number"
                  min={1}
                  value={f.intermediateValidityDays}
                  onChange={(e) => set("intermediateValidityDays", Number(e.target.value))}
                  hint="At most until the root expires."
                />
              )}
              <TextInput
                label="Default certificate lifetime (hours)"
                type="number"
                min={1}
                value={f.defaultCertHours}
                onChange={(e) => set("defaultCertHours", Number(e.target.value))}
              />
              <TextInput
                label="Maximum certificate lifetime (hours)"
                type="number"
                min={1}
                value={f.maxCertHours}
                onChange={(e) => set("maxCertHours", Number(e.target.value))}
                hint={`≈ ${(f.maxCertHours / 24).toFixed(0)} ${(f.maxCertHours / 24).toFixed(0) === "1" ? "day" : "days"}`}
              />
            </div>
          </Section>

          <Section title="Options">
            <Checkbox
              label="Enable ACME"
              description="Creates an ACME provisioner (e.g. for certbot, Caddy, Traefik)."
              checked={f.acme}
              onChange={(e) => set("acme", e.target.checked)}
            />
            <Checkbox
              label="SSH certificates"
              description="Generates keys for an SSH CA that issues user and host certificates for OpenSSH."
              checked={f.ssh}
              onChange={(e) => set("ssh", e.target.checked)}
            />
            <Checkbox
              label="Start automatically"
              description={node === "local" ? "The CA starts with CA Manager." : "The CA starts with its CA server."}
              checked={f.autostart}
              onChange={(e) => set("autostart", e.target.checked)}
            />
            <Checkbox label="Start immediately" checked={f.startNow} onChange={(e) => set("startNow", e.target.checked)} />
          </Section>
        </Card>

        <div className="mt-6 flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={() => navigate("/cas")}>
            Cancel
          </Button>
          <Button type="submit" loading={create.isPending}>
            {create.isPending ? "Creating CA …" : "Create CA"}
          </Button>
        </div>
      </form>
    </>
  );
}
