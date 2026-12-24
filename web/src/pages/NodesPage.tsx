import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errorMessage, formatDate, type CANode } from "../api";
import { useAuth } from "../auth";
import { Alert, Badge, Button, Card, Loading, Modal, PageHeader, TextInput, cx, table } from "../components/ui";
import { casKey } from "./CAsPage";

const nodesKey = ["nodes"] as const;

/** CA servers; only administrators may query them. */
export function useNodes(poll = false) {
  const { user } = useAuth();
  return useQuery({
    queryKey: nodesKey,
    enabled: user?.role === "admin",
    refetchInterval: poll ? 10000 : false,
    queryFn: () => api.get<{ items: CANode[] }>("/nodes").then((r) => r.items),
  });
}

export default function NodesPage() {
  const nodes = useNodes(true);
  const [pairOpen, setPairOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<CANode | null>(null);
  const [removeTarget, setRemoveTarget] = useState<CANode | null>(null);
  const [notice, setNotice] = useState<{ tone: "success" | "warning"; text: string } | null>(null);

  return (
    <>
      <PageHeader
        title="CA servers"
        description="Machines that CAs run on. Private keys only leave the server when you move a CA, and then encrypted."
        actions={<Button onClick={() => setPairOpen(true)}>Pair CA server</Button>}
      />

      {notice && (
        <div className="mb-4">
          <Alert tone={notice.tone}>{notice.text}</Alert>
        </div>
      )}

      <Card className="overflow-hidden">
        {nodes.isPending ? (
          <Loading />
        ) : nodes.isError ? (
          <div className="p-4">
            <Alert>{errorMessage(nodes.error)}</Alert>
          </div>
        ) : (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead className={table.thead}>
                <tr>
                  <th className={table.th}>Name</th>
                  <th className={table.th}>Status</th>
                  <th className={table.th}>Address</th>
                  <th className={table.th}>CAs</th>
                  <th className={table.th}>Version</th>
                  <th className={table.th}>Last reached</th>
                  <th className={cx(table.th, "text-right")}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className={table.tbody}>
                {nodes.data.map((n) => (
                  <tr key={n.id} className={cx(table.tr, "align-top text-fg-muted")}>
                    <td className={cx(table.td, "font-medium text-fg")}>
                      {n.name}
                      <span className="block text-xs font-normal text-fg-subtle">{n.local ? "On CA Manager" : n.hostname}</span>
                    </td>
                    <td className={table.td}>
                      {n.online ? <Badge tone="green">Connected</Badge> : <Badge tone="red">Unreachable</Badge>}
                      {!n.online && n.lastError && <span className="mt-1 block max-w-xs text-xs text-fg-subtle">{n.lastError}</span>}
                    </td>
                    <td className={cx(table.td, "font-mono text-xs whitespace-nowrap")}>{n.address || "–"}</td>
                    <td className={cx(table.td, "tabular")}>{n.caCount}</td>
                    <td className={cx(table.td, "font-mono text-xs whitespace-nowrap")}>{n.version || "–"}</td>
                    <td className={cx(table.td, "tabular whitespace-nowrap")}>{n.local ? "–" : formatDate(n.lastSeenAt)}</td>
                    <td className={table.td}>
                      {!n.local && (
                        <div className="flex justify-end gap-2">
                          <Button size="sm" variant="secondary" onClick={() => setEditTarget(n)}>
                            Edit
                          </Button>
                          <Button size="sm" variant="danger-subtle" onClick={() => setRemoveTarget(n)}>
                            Remove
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

      <PairModal
        open={pairOpen}
        onClose={() => setPairOpen(false)}
        onDone={(n) => setNotice({ tone: "success", text: `“${n.name}” is paired. You can now select this CA server when creating a CA.` })}
      />
      {editTarget && <EditModal key={editTarget.id} node={editTarget} onClose={() => setEditTarget(null)} />}
      {removeTarget && (
        <RemoveModal
          key={removeTarget.id}
          node={removeTarget}
          onClose={() => setRemoveTarget(null)}
          onDone={(unpaired) =>
            setNotice(
              unpaired
                ? { tone: "success", text: `“${removeTarget.name}” was removed.` }
                : {
                    tone: "warning",
                    text: `“${removeTarget.name}” was removed but was unreachable. Before pairing it again, run “ca-node unpair” there.`,
                  },
            )
          }
        />
      )}
    </>
  );
}

/** After changes to CA servers, the CA lists are outdated as well. */
function useRefresh() {
  const qc = useQueryClient();
  return () => {
    void qc.invalidateQueries({ queryKey: nodesKey });
    void qc.invalidateQueries({ queryKey: casKey });
  };
}

function PairModal({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (n: CANode) => void }) {
  const refresh = useRefresh();
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const [code, setCode] = useState("");
  const pair = useMutation({
    mutationFn: () => api.post<{ node: CANode }>("/nodes", { name, address, code }),
    onSuccess: (res) => {
      refresh();
      onDone(res.node);
      close();
    },
  });

  function close() {
    setName("");
    setAddress("");
    setCode("");
    pair.reset();
    onClose();
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    pair.mutate();
  }

  return (
    <Modal
      open={open}
      title="Pair CA server"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button type="submit" form="pair-node" loading={pair.isPending}>
            Pair
          </Button>
        </>
      }
    >
      <form id="pair-node" onSubmit={submit} className="space-y-4">
        <p>
          <code className="font-mono text-xs text-fg">ca-node</code> must be running on the new server. There,{" "}
          <code className="font-mono text-xs text-fg">ca-node pair</code> generates the pairing code; it is valid for 15 minutes and only once.
        </p>
        {pair.isError && <Alert>{errorMessage(pair.error)}</Alert>}
        <TextInput label="Name" required maxLength={64} autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Data center 2" />
        <TextInput
          label="Address"
          required
          autoComplete="off"
          value={address}
          onChange={(e) => setAddress(e.target.value)}
          placeholder="10.0.0.3"
          hint="Name or IP address, optionally with a port (default: 9443). CA Manager establishes the connection."
        />
        <TextInput label="Pairing code" required autoComplete="off" spellCheck={false} value={code} onChange={(e) => setCode(e.target.value)} className="font-mono" />
      </form>
    </Modal>
  );
}

function EditModal({ node, onClose }: { node: CANode; onClose: () => void }) {
  const refresh = useRefresh();
  const [name, setName] = useState(node.name);
  const [address, setAddress] = useState(node.address);
  const save = useMutation({
    mutationFn: () => api.patch<{ node: CANode }>(`/nodes/${node.id}`, { name, address }),
    onSuccess: () => {
      refresh();
      onClose();
    },
  });

  return (
    <Modal
      open
      title="Edit CA server"
      onClose={onClose}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="edit-node" loading={save.isPending}>
            Save
          </Button>
        </>
      }
    >
      <form
        id="edit-node"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
        className="space-y-4"
      >
        {save.isError && <Alert>{errorMessage(save.error)}</Alert>}
        <TextInput label="Name" required maxLength={64} value={name} onChange={(e) => setName(e.target.value)} />
        <TextInput
          label="Address"
          required
          value={address}
          onChange={(e) => setAddress(e.target.value)}
          hint="If the server moves, the new address is all you need; the pairing is kept."
        />
      </form>
    </Modal>
  );
}

function RemoveModal({ node, onClose, onDone }: { node: CANode; onClose: () => void; onDone: (unpaired: boolean) => void }) {
  const refresh = useRefresh();
  const [confirm, setConfirm] = useState("");
  const remove = useMutation({
    mutationFn: () => api.del<{ unpaired: boolean }>(`/nodes/${node.id}?confirm=${encodeURIComponent(confirm)}`),
    onSuccess: (res) => {
      refresh();
      onDone(res.unpaired);
      onClose();
    },
  });

  return (
    <Modal
      open
      title="Remove CA server"
      onClose={onClose}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="remove-node" variant="danger" disabled={confirm !== node.name} loading={remove.isPending}>
            Remove
          </Button>
        </>
      }
    >
      <form
        id="remove-node"
        onSubmit={(e) => {
          e.preventDefault();
          remove.mutate();
        }}
        className="space-y-4"
      >
        {remove.isError && <Alert>{errorMessage(remove.error)}</Alert>}
        <p>
          CA Manager will no longer manage <strong className="text-fg">{node.name}</strong>.
          {node.caCount > 0 &&
            ` ${node.caCount === 1 ? "The CA" : `The ${node.caCount} CAs`} on this server ${node.caCount === 1 ? "keeps" : "keep"} running but ${node.caCount === 1 ? "disappears" : "disappear"} from the web interface until the server is paired again.`}
        </p>
        <TextInput label={`Type “${node.name}” to confirm`} autoComplete="off" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
      </form>
    </Modal>
  );
}
