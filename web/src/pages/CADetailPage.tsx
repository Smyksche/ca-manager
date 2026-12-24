import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useLocation, useNavigate, useParams } from "react-router";
import { api, downloadPost, errorMessage, formatDate, keyTypeLabel, rootModeLabel, type CA, type CertInfo } from "../api";
import { useAuth } from "../auth";
import { CAStatusBadge, CopyValue, Expiry, isBusy, isUp } from "../components/ca";
import { Alert, Button, Card, CardHeader, Checkbox, DescItem, DescList, EmptyState, Loading, Modal, PageHeader, Select, Tabs, TextArea, TextInput, buttonClass, linkClass } from "../components/ui";
import { PolicyTab, ProvisionersTab } from "./CAAdminTabs";
import { CertificatesTab } from "./CACertsTab";
import { SSHTab } from "./CASSHTab";
import CAConfigTab from "./CAConfigTab";
import { MoveModal, MoveStatus } from "./CAMove";
import { caDetailKey, casKey } from "./CAsPage";
import { useNodes } from "./NodesPage";

type Tab = "overview" | "certificates" | "ssh" | "config" | "provisioners" | "policy" | "logs" | "manage";

const caKey = caDetailKey;

export default function CADetailPage() {
  const { id = "" } = useParams();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const location = useLocation();
  const navigate = useNavigate();
  // Show notices from the creation only once, then remove them from the history.
  const [navState] = useState(() => (location.state ?? {}) as { startError?: string; created?: boolean });
  const [created, setCreated] = useState(!!navState.created);
  useEffect(() => {
    if (location.state) navigate(location.pathname, { replace: true, state: null });
  }, [location.state, location.pathname, navigate]);
  const [tab, setTab] = useState<Tab>("overview");
  const qc = useQueryClient();
  const [actionError, setActionError] = useState<string | null>(navState.startError ?? null);

  const ca = useQuery({
    queryKey: caKey(id),
    queryFn: () => api.get<{ ca: CA }>(`/cas/${id}`).then((r) => r.ca),
    refetchInterval: (q) => (q.state.data?.move?.running ? 1000 : q.state.data && isBusy(q.state.data.status) ? 1500 : 8000),
  });

  const action = useMutation({
    mutationFn: (op: "start" | "stop" | "restart") => api.post<{ ca: CA }>(`/cas/${id}/${op}`),
    onMutate: () => {
      setActionError(null);
      setCreated(false);
    },
    onSuccess: (res) => qc.setQueryData(caKey(id), res.ca),
    onError: (err) => setActionError(errorMessage(err)),
    onSettled: () => void qc.invalidateQueries({ queryKey: casKey }),
  });

  if (ca.isPending) return <Loading />;
  if (ca.isError) {
    return (
      <EmptyState title="CA not found">
        <Link to="/cas" className={linkClass}>
          Back to overview
        </Link>
      </EmptyState>
    );
  }
  const c = ca.data;
  const archived = !!c.archivedAt;
  const unreachable = c.status.state === "unreachable";

  return (
    <>
      <PageHeader
        back={{ to: "/cas", label: "Certificate authorities" }}
        title={c.name}
        description={c.description || undefined}
        meta={
          <>
            <CAStatusBadge status={c.status} archived={archived} move={c.move} />
            <span className="font-mono text-xs">{c.url}</span>
            <span>{keyTypeLabel[c.keyType] ?? c.keyType}</span>
            {c.node && <span>CA server {c.node.name}</span>}
          </>
        }
        actions={
          isAdmin &&
          !archived &&
          !unreachable &&
          !c.move &&
          (isUp(c.status) ? (
            <>
              <Button variant="secondary" disabled={isBusy(c.status)} loading={action.isPending && action.variables === "restart"} onClick={() => action.mutate("restart")}>
                Restart
              </Button>
              <Button variant="secondary" disabled={isBusy(c.status)} loading={action.isPending && action.variables === "stop"} onClick={() => action.mutate("stop")}>
                Stop
              </Button>
            </>
          ) : (
            <Button disabled={isBusy(c.status)} loading={action.isPending && action.variables === "start"} onClick={() => action.mutate("start")}>
              Start
            </Button>
          ))
        }
      />

      {created && !actionError && (
        <div className="mb-4">
          <Alert tone="success">The CA was created.</Alert>
        </div>
      )}
      {actionError && (
        <div className="mb-4">
          <Alert>
            {actionError}{" "}
            <button type="button" className="font-medium underline" onClick={() => setTab("logs")}>
              View log
            </button>
          </Alert>
        </div>
      )}
      <MoveStatus ca={c} />
      {unreachable && (
        <div className="mb-4">
          <Alert tone="warning">
            The CA server “{c.node?.name}” is unreachable{c.status.lastError ? ` (${c.status.lastError})` : ""}. This is the last known
            state. Whether the CA is running cannot be determined from here.
          </Alert>
        </div>
      )}
      {c.configPending && (
        <div className="mb-4">
          <Alert tone="info">
            The configuration was changed. The changes take effect after a restart.
            {isAdmin && (
              <>
                {" "}
                <button type="button" className="font-medium underline" disabled={action.isPending} onClick={() => action.mutate("restart")}>
                  Restart now
                </button>
              </>
            )}
          </Alert>
        </div>
      )}
      {!actionError && (c.status.state === "failed" || c.status.state === "crashed") && c.status.lastError && (
        <div className="mb-4">
          <Alert>{c.status.lastError}</Alert>
        </div>
      )}

      <Tabs
        value={tab}
        onChange={(key) => {
          setTab(key);
          setCreated(false);
        }}
        items={[
          ["overview", "Overview"],
          ["certificates", "Certificates"],
          ["ssh", "SSH"],
          ["config", "Configuration"],
          ["provisioners", "Provisioners"],
          ["policy", "Policy"],
          ["logs", "Log"],
          ...(isAdmin ? ([["manage", "Administration"]] as const) : []),
        ]}
      />

      {tab === "overview" && <Overview ca={c} />}
      {tab === "certificates" && <CertificatesTab ca={c} />}
      {tab === "ssh" && <SSHTab ca={c} />}
      {tab === "config" && <CAConfigTab ca={c} />}
      {tab === "provisioners" && <ProvisionersTab ca={c} />}
      {tab === "policy" && <PolicyTab ca={c} />}
      {tab === "logs" && <Logs id={c.id} />}
      {tab === "manage" && isAdmin && <Manage ca={c} />}
    </>
  );
}

function Overview({ ca }: { ca: CA }) {
  const bootstrap = `step ca bootstrap --ca-url ${ca.url} --fingerprint ${ca.rootFingerprint}`;
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Connection" description="Addresses and fingerprint for clients and ACME." />
        <DescList>
          <DescItem label="CA URL">
            <CopyValue value={ca.url} />
          </DescItem>
          {ca.acmeEnabled && (
            <DescItem label="ACME directory">
              <CopyValue value={`${ca.url}/acme/acme/directory`} />
            </DescItem>
          )}
          <DescItem label="Root fingerprint (SHA-256)">
            <CopyValue value={ca.rootFingerprint} />
          </DescItem>
          <DescItem label="Set up a client">
            <CopyValue value={bootstrap} />
          </DescItem>
          <DescItem label="DNS names">{ca.dnsNames.join(", ")}</DescItem>
        </DescList>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        {ca.root && <CertCard title="Root CA" cert={ca.root} id={ca.id} which="root" note={!ca.rootKeyStored ? "Root key not stored (offline root)" : undefined} />}
        {ca.intermediate && <CertCard title="Intermediate CA" cert={ca.intermediate} id={ca.id} which="intermediate" />}
      </div>

      <Card>
        <CardHeader
          title="Details"
          actions={
            <a href={`/api/cas/${ca.id}/certs/chain`} className={buttonClass("secondary", "sm")}>
              Download certificate chain
            </a>
          }
        />
        <DescList>
          {ca.node && <DescItem label="CA server">{ca.node.name}</DescItem>}
          <DescItem label="Origin">{rootModeLabel[ca.rootMode]}</DescItem>
          <DescItem label="Key type">{keyTypeLabel[ca.keyType] ?? ca.keyType}</DescItem>
          <DescItem label="Port">{ca.port}</DescItem>
          <DescItem label="Automatic start">{ca.autostart ? "Yes" : "No"}</DescItem>
          <DescItem label="Created">
            {formatDate(ca.createdAt)}
            {ca.createdBy && ` by ${ca.createdBy}`}
          </DescItem>
          {ca.status.startedAt && isUp(ca.status) && <DescItem label="Running since">{formatDate(ca.status.startedAt)}</DescItem>}
          <DescItem label="Internal ID">
            <code className="font-mono text-xs">{ca.id}</code>
          </DescItem>
        </DescList>
      </Card>
    </div>
  );
}

function CertCard({ title, cert, id, which, note }: { title: string; cert: CertInfo; id: string; which: string; note?: string }) {
  return (
    <Card>
      <CardHeader
        title={title}
        actions={
          <a href={`/api/cas/${id}/certs/${which}`} className={buttonClass("secondary", "sm")}>
            Download
          </a>
        }
      />
      <DescList>
        <DescItem label="Subject">
          <span className="break-words">{cert.subject}</span>
        </DescItem>
        <DescItem label="Valid from">
          <span className="tabular text-fg-muted">{formatDate(cert.notBefore)}</span>
        </DescItem>
        <DescItem label="Valid until">
          <Expiry value={cert.notAfter} />
        </DescItem>
        <DescItem label="Key">{cert.keyAlgorithm}</DescItem>
        <DescItem label="Serial number">
          <code className="font-mono text-xs break-all">{cert.serial}</code>
        </DescItem>
        {note && <DescItem label="Note">{note}</DescItem>}
      </DescList>
    </Card>
  );
}

function Logs({ id }: { id: string }) {
  const [lines, setLines] = useState(300);
  const [follow, setFollow] = useState(true);
  const pre = useRef<HTMLPreElement>(null);
  const logs = useQuery({
    queryKey: [...casKey, "logs", id, lines],
    queryFn: () => api.get<{ lines: string[] }>(`/cas/${id}/logs?lines=${lines}`).then((r) => r.lines),
    refetchInterval: follow ? 3000 : false,
  });
  useEffect(() => {
    if (follow && pre.current) pre.current.scrollTop = pre.current.scrollHeight;
  }, [logs.data, follow]);

  return (
    <Card className="overflow-hidden">
      <CardHeader
        title="Log"
        actions={
          <div className="flex items-center gap-4">
            <Checkbox label="Live" checked={follow} onChange={(e) => setFollow(e.target.checked)} />
            <Select aria-label="Number of lines" value={lines} onChange={(e) => setLines(Number(e.target.value))} className="w-32">
              {[100, 300, 1000, 5000].map((n) => (
                <option key={n} value={n}>
                  {n} lines
                </option>
              ))}
            </Select>
          </div>
        }
      />
      {logs.isError ? (
        <div className="p-4">
          <Alert>{errorMessage(logs.error)}</Alert>
        </div>
      ) : (
        <pre
          ref={pre}
          className="max-h-[65vh] min-h-48 overflow-auto bg-subtle/60 px-4 py-3 font-mono text-xs leading-relaxed whitespace-pre-wrap text-fg-muted"
        >
          {logs.data?.length ? logs.data.join("\n") : logs.isPending ? "Loading …" : "No log entries yet."}
        </pre>
      )}
    </Card>
  );
}

function Manage({ ca }: { ca: CA }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const archived = !!ca.archivedAt;
  const [editOpen, setEditOpen] = useState(false);
  const [backupOpen, setBackupOpen] = useState(false);
  const [moveOpen, setMoveOpen] = useState(false);
  const [archiveOpen, setArchiveOpen] = useState(false);
  // Moving is only possible if there are CA servers besides the local one.
  const nodes = useNodes().data;
  const canMove = !archived && (nodes?.length ?? 0) > 1;
  const blocked = !!ca.move;
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [msg, setMsg] = useState<{ tone: "error" | "success"; text: string } | null>(null);

  const restore = useMutation({
    mutationFn: () => api.post<{ ca: CA }>(`/cas/${ca.id}/restore`),
    onSuccess: (res) => {
      qc.setQueryData(caKey(ca.id), res.ca);
      void qc.invalidateQueries({ queryKey: casKey });
      setMsg({ tone: "success", text: "The CA was restored. It is stopped and can now be started." });
    },
    onError: (err) => setMsg({ tone: "error", text: errorMessage(err) }),
  });

  return (
    <div className="space-y-6">
      {msg && <Alert tone={msg.tone}>{msg.text}</Alert>}

      <Card>
        <CardHeader title="General" />
        <div className="divide-y divide-line">
          {!archived && (
            <ManageItem
              title="Basic information"
              text="Change the name, description and automatic start."
              action={
                <Button variant="secondary" disabled={blocked} onClick={() => setEditOpen(true)}>
                  Edit
                </Button>
              }
            />
          )}
          {canMove && (
            <ManageItem
              title="Move"
              text={`Moves the CA with its keys, certificates and settings to another CA server. Currently: ${ca.node?.name ?? "Local"}.`}
              action={
                <Button variant="secondary" disabled={blocked || ca.status.state === "unreachable"} onClick={() => setMoveOpen(true)}>
                  Move
                </Button>
              }
            />
          )}
          <ManageItem
            title="Backup"
            text="ZIP with the configuration, certificates, database and private keys, encrypted with a backup password. The CA keeps running."
            action={
              <Button variant="secondary" onClick={() => setBackupOpen(true)}>
                Download backup
              </Button>
            }
          />
          {archived && (
            <ManageItem
              title="Restore"
              text="Brings the CA back from the archive. It is stopped afterwards."
              action={
                <Button variant="secondary" loading={restore.isPending} onClick={() => restore.mutate()}>
                  Restore
                </Button>
              }
            />
          )}
        </div>
      </Card>

      <Card className="border-danger-line">
        <CardHeader title={<span className="text-danger">Danger zone</span>} />
        <div className="divide-y divide-line">
          {!archived ? (
            <ManageItem
              title="Archive"
              text="Stops the CA and moves it to the archive. Its name and port become available again. Archived CAs can be restored or permanently deleted."
              action={
                <Button variant="danger-subtle" disabled={blocked} onClick={() => setArchiveOpen(true)}>
                  Archive
                </Button>
              }
            />
          ) : (
            <ManageItem
              title="Delete permanently"
              text="Deletes all files of the CA including its keys and database. This cannot be undone."
              action={
                <Button variant="danger-subtle" onClick={() => setDeleteOpen(true)}>
                  Delete permanently
                </Button>
              }
            />
          )}
        </div>
      </Card>

      <MoveModal ca={ca} open={moveOpen} onClose={() => setMoveOpen(false)} />
      <EditModal ca={ca} open={editOpen} onClose={() => setEditOpen(false)} />
      <BackupModal
        ca={ca}
        open={backupOpen}
        onClose={() => setBackupOpen(false)}
        onDone={() => {
          setMsg({ tone: "success", text: "Backup created." });
          void qc.invalidateQueries({ queryKey: caKey(ca.id) });
        }}
      />
      <ArchiveModal ca={ca} open={archiveOpen} onClose={() => setArchiveOpen(false)} />
      <DeleteModal ca={ca} open={deleteOpen} onClose={() => setDeleteOpen(false)} onDeleted={() => navigate("/cas", { replace: true })} />
    </div>
  );
}

function ManageItem({ title, text, action }: { title: string; text: string; action: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 px-4 py-4">
      <div className="max-w-2xl min-w-0 flex-1">
        <h3 className="text-sm font-medium text-fg">{title}</h3>
        <p className="mt-0.5 text-[13px] text-fg-subtle">{text}</p>
      </div>
      {action}
    </div>
  );
}

function EditModal({ ca, open, onClose }: { ca: CA; open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState(ca.name);
  const [description, setDescription] = useState(ca.description);
  const [autostart, setAutostart] = useState(ca.autostart);
  useEffect(() => {
    if (open) {
      setName(ca.name);
      setDescription(ca.description);
      setAutostart(ca.autostart);
    }
  }, [open, ca]);
  const save = useMutation({
    mutationFn: () => api.patch<{ ca: CA }>(`/cas/${ca.id}`, { name, description, autostart }),
    onSuccess: (res) => {
      qc.setQueryData(caKey(ca.id), res.ca);
      void qc.invalidateQueries({ queryKey: casKey });
      close();
    },
  });
  function close() {
    save.reset();
    onClose();
  }
  return (
    <Modal
      open={open}
      title="Edit basic information"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button type="submit" form="edit-ca" loading={save.isPending}>
            Save
          </Button>
        </>
      }
    >
      <form
        id="edit-ca"
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        {save.isError && <Alert>{errorMessage(save.error)}</Alert>}
        <TextInput label="Name" required maxLength={64} value={name} onChange={(e) => setName(e.target.value)} hint="Only changes the display name, not the certificates." />
        <TextArea label="Description" rows={3} maxLength={500} value={description} onChange={(e) => setDescription(e.target.value)} className="font-sans text-sm" />
        <Checkbox label="Start automatically" checked={autostart} onChange={(e) => setAutostart(e.target.checked)} />
      </form>
    </Modal>
  );
}

const MIN_BACKUP_PASSWORD = 12;

function BackupModal({ ca, open, onClose, onDone }: { ca: CA; open: boolean; onClose: () => void; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  function close() {
    setPassword("");
    setRepeat("");
    setError(null);
    onClose();
  }
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (password.length < MIN_BACKUP_PASSWORD) {
      setError(`The backup password must be at least ${MIN_BACKUP_PASSWORD} characters long.`);
      return;
    }
    if (password !== repeat) {
      setError("The passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await downloadPost(`/cas/${ca.id}/backup`, "backup.zip", { password });
      close();
      onDone();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      open={open}
      title="Download backup"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button type="submit" form="backup" loading={busy}>
            Download
          </Button>
        </>
      }
    >
      <form id="backup" className="space-y-4" onSubmit={(e) => void submit(e)}>
        <p>
          The private keys in the backup are encrypted with this password (PKCS#8). The backup is useless without the
          password – please keep it safe, e.g. in a password manager.
        </p>
        {error && <Alert>{error}</Alert>}
        <TextInput
          label="Backup password"
          type="password"
          autoComplete="new-password"
          required
          minLength={MIN_BACKUP_PASSWORD}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          hint={`At least ${MIN_BACKUP_PASSWORD} characters.`}
        />
        <TextInput
          label="Repeat password"
          type="password"
          autoComplete="new-password"
          required
          value={repeat}
          onChange={(e) => setRepeat(e.target.value)}
        />
      </form>
    </Modal>
  );
}

function ArchiveModal({ ca, open, onClose }: { ca: CA; open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const archive = useMutation({
    mutationFn: () => api.post<{ ca: CA }>(`/cas/${ca.id}/archive`),
    onSuccess: (res) => {
      qc.setQueryData(caKey(ca.id), res.ca);
      void qc.invalidateQueries({ queryKey: casKey });
      close();
    },
  });
  function close() {
    archive.reset();
    onClose();
  }
  return (
    <Modal
      open={open}
      title="Archive CA"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button variant="danger" loading={archive.isPending} onClick={() => archive.mutate()}>
            Archive
          </Button>
        </>
      }
    >
      {archive.isError && <Alert>{errorMessage(archive.error)}</Alert>}
      <p>
        <strong className="text-fg">{ca.name}</strong> will be stopped and moved to the archive. Clients can then no longer
        obtain certificates from this CA. Certificates that have already been issued remain valid.
      </p>
    </Modal>
  );
}

function DeleteModal({ ca, open, onClose, onDeleted }: { ca: CA; open: boolean; onClose: () => void; onDeleted: () => void }) {
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState("");
  const del = useMutation({
    mutationFn: () => api.del(`/cas/${ca.id}?confirm=${encodeURIComponent(confirm)}`),
    onSuccess: () => {
      qc.removeQueries({ queryKey: caKey(ca.id) });
      void qc.invalidateQueries({ queryKey: casKey });
      onDeleted();
    },
  });
  function close() {
    setConfirm("");
    del.reset();
    onClose();
  }
  return (
    <Modal
      open={open}
      title="Delete CA permanently"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button variant="danger" disabled={confirm !== ca.name} loading={del.isPending} onClick={() => del.mutate()}>
            Delete permanently
          </Button>
        </>
      }
    >
      {del.isError && <Alert>{errorMessage(del.error)}</Alert>}
      <p>
        All files of <strong className="text-fg">{ca.name}</strong> will be deleted, including the private keys and the
        database. Without a backup, the CA cannot be restored afterwards.
      </p>
      <TextInput label={`Type “${ca.name}” to confirm`} autoComplete="off" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
    </Modal>
  );
}
