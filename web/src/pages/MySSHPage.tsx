import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, certStatusLabel, downloadText, errorMessage, type SSHCert, type SSHIssueResult } from "../api";
import { signInAgain, useAuth } from "../auth";
import { Alert, Badge, Button, Card, CardHeader, EmptyState, Loading, Modal, PageHeader, Segmented, TextArea, TextInput, cx, linkClass, table } from "../components/ui";
import { DownloadTile } from "./CACertsTab";
import { CodeBlock, fileBase, fmtDuration, SSHExpiry, statusTone, textType } from "./CASSHTab";

interface Access {
  ca: { id: string; name: string };
  options: { provisioner: string; principals: string[]; lifetime: string; error?: string }[];
  certificates: SSHCert[];
}

interface MySSH {
  /** Signed in through OpenID Connect? */
  available: boolean;
  /** Whether the sign-in is recent enough for a new certificate. */
  fresh: boolean;
  incomplete: boolean;
  items: Access[];
}

const myKey = ["me", "ssh"] as const;

const isReauth = (e: unknown) => e instanceof ApiError && e.code === "reauth_required";

// The file name determines whether ssh finds the certificate for the key. The
// browser remembers it per key.
const nameKey = (fingerprint: string) => `ca-manager-ssh-key:${fingerprint}`;

function rememberName(fingerprint: string, name: string) {
  try {
    localStorage.setItem(nameKey(fingerprint), name);
  } catch {
    // without storage, the default name applies
  }
}

function keyFile(c: SSHCert): string {
  try {
    const known = localStorage.getItem(nameKey(c.keyFingerprint));
    if (known) return known;
  } catch {
    // see above
  }
  return defaultName(c.keyType);
}

/** File name that ssh-keygen suggests for the key type. */
function defaultName(keyType: string): string {
  if (keyType.startsWith("sk-ssh-ed25519")) return "id_ed25519_sk";
  if (keyType.startsWith("sk-ecdsa")) return "id_ecdsa_sk";
  if (keyType.startsWith("ecdsa")) return "id_ecdsa";
  return keyType === "ssh-rsa" ? "id_rsa" : "id_ed25519";
}

export default function MySSHPage() {
  const { user } = useAuth();
  const [issue, setIssue] = useState<{ access: Access; option: number } | null>(null);
  const [revoke, setRevoke] = useState<{ ca: string; cert: SSHCert } | null>(null);
  const q = useQuery({ queryKey: myKey, queryFn: () => api.get<MySSH>("/me/ssh") });

  return (
    <>
      <PageHeader title="My SSH access" description="Certificates you use to sign in to servers via SSH." />
      {q.isPending ? (
        <Loading />
      ) : q.isError ? (
        <Alert>{errorMessage(q.error)}</Alert>
      ) : !q.data.available ? (
        <Card>
          <EmptyState title="Not available for your account">
            You only have your own SSH access if you sign in through OpenID Connect, for example with Keycloak.
          </EmptyState>
        </Card>
      ) : (
        <div className="space-y-4">
          {!q.data.fresh && (
            <Alert tone="info">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span>You have to sign in again to get a new certificate. Your last sign-in was too long ago.</span>
                <Button size="sm" variant="secondary" onClick={() => user?.source && signInAgain(user.source.id)}>
                  Sign in again
                </Button>
              </div>
            </Alert>
          )}
          {q.data.incomplete && (
            <Alert tone="warning">At least one certificate authority is currently unreachable. Something may be missing here.</Alert>
          )}
          {q.data.items.length === 0 && (q.data.fresh || q.data.incomplete) && (
            <Card>
              <EmptyState title="No SSH access set up">
                Your account has not been granted access. Please contact an administrator.
              </EmptyState>
            </Card>
          )}
          {q.data.items.map((a) => (
            <AccessCard
              key={a.ca.id}
              access={a}
              fresh={q.data.fresh}
              onIssue={(option) => setIssue({ access: a, option })}
              onRevoke={(cert) => setRevoke({ ca: a.ca.id, cert })}
            />
          ))}
        </div>
      )}
      <IssueModal target={issue} onClose={() => setIssue(null)} />
      <RevokeModal target={revoke} onClose={() => setRevoke(null)} />
    </>
  );
}

function AccessCard({
  access: a,
  fresh,
  onIssue,
  onRevoke,
}: {
  access: Access;
  fresh: boolean;
  onIssue: (option: number) => void;
  onRevoke: (c: SSHCert) => void;
}) {
  return (
    <section aria-label={a.ca.name}>
      <Card className="overflow-hidden">
        <CardHeader title={a.ca.name} description={a.options.length === 0 ? "You cannot get a new certificate here at the moment." : undefined} />
        {a.options.map((o, i) => (
          <div key={o.provisioner} className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
            {o.error ? (
              <Alert tone="warning">{o.error} Please contact an administrator.</Alert>
            ) : (
              <>
                <div className="text-sm">
                  Signs in to the server as <strong className="font-medium text-fg">{o.principals[0]}</strong>
                  <div className="text-[13px] text-fg-subtle">
                    A new certificate is valid for {fmtDuration(o.lifetime)}
                    {a.options.length > 1 && ` (through ${o.provisioner})`}
                  </div>
                </div>
                <Button disabled={!fresh} onClick={() => onIssue(i)}>
                  Get certificate
                </Button>
              </>
            )}
          </div>
        ))}
        {a.certificates.length === 0 ? (
          <p className="px-4 py-3 text-[13px] text-fg-subtle">You do not have a certificate here yet.</p>
        ) : (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead className={table.thead}>
                <tr>
                  <th className={table.th}>Valid until</th>
                  <th className={table.th}>Status</th>
                  <th className={cx(table.th, "hidden md:table-cell")}>Key</th>
                  <th className={table.th}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className={table.tbody}>
                {a.certificates.map((c) => (
                  <tr key={c.serial} className={table.tr}>
                    <td className={cx(table.td, "whitespace-nowrap")}>
                      <SSHExpiry c={c} />
                    </td>
                    <td className={table.td}>
                      <Badge tone={statusTone[c.status]}>{certStatusLabel[c.status]}</Badge>
                    </td>
                    <td className={cx(table.td, "hidden max-w-xs truncate font-mono text-xs text-fg-subtle md:table-cell")} title={c.keyFingerprint}>
                      {c.keyFingerprint}
                    </td>
                    <td className={table.td}>
                      {c.status === "valid" && (
                        <div className="flex justify-end gap-2">
                          {c.certificate && (
                            <Button size="sm" variant="secondary" onClick={() => downloadText(`${keyFile(c)}-cert.pub`, c.certificate!, textType)}>
                              Download
                            </Button>
                          )}
                          <Button size="sm" variant="secondary" onClick={() => onRevoke(c)}>
                            Revoke
                          </Button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </section>
  );
}

// ---- Get certificate --------------------------------------------------------

function IssueModal({ target, onClose }: { target: { access: Access; option: number } | null; onClose: () => void }) {
  const qc = useQueryClient();
  const { user } = useAuth();
  const [mode, setMode] = useState<"own" | "generate">("own");
  const [publicKey, setPublicKey] = useState("");
  const [file, setFile] = useState("");
  const [wrongFile, setWrongFile] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [result, setResult] = useState<{ res: SSHIssueResult; name: string } | null>(null);
  const option = target?.access.options[target.option];

  useEffect(() => {
    if (!target) return;
    // The most recently used key is usually still the right one.
    const last = target.access.certificates.find((c) => c.type === "user" && c.publicKey);
    setMode("own");
    setPublicKey(last?.publicKey ?? "");
    setFile(last ? keyFile(last) : "");
    setWrongFile(false);
    setPassphrase("");
    setResult(null);
  }, [target]);

  const issue = useMutation({
    mutationFn: () =>
      api.post<SSHIssueResult>(`/me/ssh/${target!.access.ca.id}/certificates`, {
        provisioner: option!.provisioner,
        ...(mode === "own" ? { publicKey } : { passphrase }),
      }),
    onSuccess: (res) => {
      const c = res.certificate;
      const name = mode === "own" ? file || defaultName(c.keyType) : `id_${fileBase(c.principals[0] ?? "")}`;
      rememberName(c.keyFingerprint, name);
      setPassphrase("");
      setResult({ res, name });
      void qc.invalidateQueries({ queryKey: myKey });
    },
    onError: (e) => {
      if (isReauth(e)) void qc.invalidateQueries({ queryKey: myKey });
    },
  });

  function close() {
    issue.reset();
    setResult(null);
    onClose();
  }

  async function readFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    const text = (await f.text()).trim();
    // Private keys do not belong in the browser.
    if (text.includes("PRIVATE KEY")) {
      setPublicKey("");
      setFile("");
      setWrongFile(true);
      return;
    }
    setWrongFile(false);
    setPublicKey(text);
    setFile(f.name.replace(/\.(pub|txt)$/, ""));
  }

  return (
    <Modal
      open={!!target}
      wide
      title={result ? "Your SSH certificate" : "Get SSH certificate"}
      onClose={close}
      footer={
        result ? (
          <Button onClick={close}>Done</Button>
        ) : (
          <>
            <Button variant="secondary" onClick={close}>
              Cancel
            </Button>
            {isReauth(issue.error) && user?.source ? (
              <Button onClick={() => signInAgain(user.source!.id)}>Sign in again</Button>
            ) : (
              <Button type="submit" form="my-ssh" loading={issue.isPending}>
                Get certificate
              </Button>
            )}
          </>
        )
      }
    >
      {result ? (
        <Result res={result.res} name={result.name} />
      ) : (
        <form
          id="my-ssh"
          className="space-y-4"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            issue.mutate();
          }}
        >
          {issue.isError && <Alert>{errorMessage(issue.error)}</Alert>}
          <Segmented
            label="Key"
            value={mode}
            onChange={setMode}
            items={[
              ["own", "My key"],
              ["generate", "Generate new key"],
            ]}
          />
          {mode === "own" ? (
            <div className="space-y-2">
              {wrongFile && <Alert>This is a private key. Choose the file ending in .pub.</Alert>}
              <TextArea
                label="Public key"
                rows={3}
                required
                spellCheck={false}
                value={publicKey}
                onChange={(e) => {
                  setPublicKey(e.target.value);
                  setFile("");
                }}
                placeholder="ssh-ed25519 AAAA… alice@laptop"
                hint="Contents of the .pub file from the .ssh folder in your home directory. The private key stays on your computer."
              />
              <label className={cx(linkClass, "inline-flex cursor-pointer text-sm")}>
                Choose file …
                <input type="file" accept=".pub,.txt" className="sr-only" onChange={(e) => void readFile(e)} />
              </label>
              <p className="text-xs text-fg-subtle">
                No key yet? <code className="font-mono">ssh-keygen -t ed25519</code> creates one.
              </p>
            </div>
          ) : (
            <TextInput
              label="Passphrase (optional)"
              type="password"
              autoComplete="new-password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              hint="Protects the new key. At least 8 characters, empty = no protection."
            />
          )}
        </form>
      )}
    </Modal>
  );
}

function Result({ res, name }: { res: SSHIssueResult; name: string }) {
  const [os, setOs] = useState<"windows" | "unix">(() => (navigator.userAgent.includes("Windows") ? "windows" : "unix"));
  const user = res.certificate.principals[0] ?? "user";
  const files = res.privateKey ? [name, `${name}-cert.pub`] : [`${name}-cert.pub`];
  // ssh only tries keys with a standard name on its own.
  const standard = /^id_(rsa|ecdsa|ecdsa_sk|ed25519|ed25519_sk)$/.test(name);
  const login = `ssh ${standard ? "" : os === "windows" ? `-i "$HOME\\.ssh\\${name}" ` : `-i "$HOME/.ssh/${name}" `}${user}@server`;
  const code =
    os === "windows"
      ? [
          `New-Item -ItemType Directory -Force "$HOME\\.ssh" | Out-Null`,
          ...files.map((f) => `Move-Item -Force "$HOME\\Downloads\\${f}" "$HOME\\.ssh\\"`),
          login,
        ]
      : ["mkdir -p -m 700 ~/.ssh", ...files.map((f) => `mv "$HOME/Downloads/${f}" ~/.ssh/`), ...(res.privateKey ? [`chmod 600 "$HOME/.ssh/${name}"`] : []), login];
  return (
    <div className="space-y-4">
      <Alert tone="success">
        Done: you can sign in as <strong>{user}</strong>. Valid until <SSHExpiry c={res.certificate} />
      </Alert>
      {res.privateKey && (
        <>
          <Alert tone="info">
            The private key is shown <strong>only once</strong>. Download both files.
            {!res.encrypted && " It is not protected by a passphrase."}
          </Alert>
          <DownloadTile title="Private key" file={name} text={res.privateKey} type={textType} />
        </>
      )}
      <DownloadTile
        title="Certificate"
        file={`${name}-cert.pub`}
        text={res.certificateText}
        type={textType}
        hint="Belongs in the same folder as the private key."
      />
      <div className="space-y-2">
        <Segmented
          label="Operating system"
          value={os}
          onChange={setOs}
          items={[
            ["windows", "Windows (PowerShell)"],
            ["unix", "Linux and macOS"],
          ]}
        />
        <CodeBlock label="Store and sign in" code={code.join("\n")} />
      </div>
    </div>
  );
}

// ---- Revoke -----------------------------------------------------------------

function RevokeModal({ target, onClose }: { target: { ca: string; cert: SSHCert } | null; onClose: () => void }) {
  const qc = useQueryClient();
  const revoke = useMutation({
    mutationFn: (t: { ca: string; cert: SSHCert }) => api.post<void>(`/me/ssh/${t.ca}/certificates/${t.cert.serial}/revoke`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: myKey });
      onClose();
    },
  });
  function close() {
    revoke.reset();
    onClose();
  }
  return (
    <Modal
      open={!!target}
      title="Revoke SSH certificate"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button variant="danger" loading={revoke.isPending} onClick={() => target && revoke.mutate(target)}>
            Revoke permanently
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {revoke.isError && <Alert>{errorMessage(revoke.error)}</Alert>}
        <p>
          Revoke the certificate if your key was lost or fell into the wrong hands. This cannot be
          undone. Servers block it as soon as they next download the revocation list.
        </p>
      </div>
    </Modal>
  );
}
