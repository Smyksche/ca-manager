import { useEffect, useState } from "react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errorMessage, type CA, type CADefaults, type CAMove } from "../api";
import { useAuth } from "../auth";
import { isUp } from "../components/ca";
import { Alert, Button, Modal, Select, TextInput, linkClass } from "../components/ui";
import { caDetailKey, casKey } from "./CAsPage";
import { useNodes } from "./NodesPage";

const nodeId = (ca: CA) => ca.node?.id ?? "local";

function useMoveAction(ca: CA) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ op, body }: { op: "" | "/resume" | "/abort"; body?: unknown }) => api.post<{ ca: CA }>(`/cas/${ca.id}/move${op}`, body ?? {}),
    onSuccess: (res) => {
      qc.setQueryData(caDetailKey(ca.id), res.ca);
      void qc.invalidateQueries({ queryKey: casKey });
    },
  });
}

export function MoveModal({ ca, open, onClose }: { ca: CA; open: boolean; onClose: () => void }) {
  const targets = (useNodes().data ?? []).filter((n) => n.id !== nodeId(ca));
  const [node, setNode] = useState("");
  const [dnsNames, setDnsNames] = useState("");
  const [port, setPort] = useState("");
  const move = useMoveAction(ca);

  const defaults = useQuery({
    queryKey: ["cas", "defaults", node],
    queryFn: () => api.get<CADefaults>(`/cas/defaults${node === "local" ? "" : `?node=${encodeURIComponent(node)}`}`),
    enabled: open && !!node,
    staleTime: 0,
    placeholderData: keepPreviousData,
  });
  const d = defaults.isPlaceholderData || defaults.isError ? undefined : defaults.data;

  const [wasOpen, setWasOpen] = useState(open);
  if (open !== wasOpen) {
    setWasOpen(open);
    setNode(targets.find((n) => n.online)?.id ?? "");
    setDnsNames(ca.dnsNames.join(", "));
    setPort("");
  }
  useEffect(() => {
    // The current port, if it is available on the target.
    if (d) setPort(String(ca.port >= d.portMin && ca.port <= d.portMax ? ca.port : d.port || ""));
  }, [d, ca.port]);

  const names = dnsNames
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const suggested = d?.dnsNames[0];

  function close() {
    move.reset();
    onClose();
  }
  return (
    <Modal
      open={open}
      title="Move CA"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button type="submit" form="move-ca" disabled={!node || !d} loading={move.isPending}>
            Move
          </Button>
        </>
      }
    >
      <form
        id="move-ca"
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          move.mutate({ op: "", body: { node, dnsNames: names, port: port ? Number(port) : 0 } }, { onSuccess: close });
        }}
      >
        {move.isError && <Alert>{errorMessage(move.error)}</Alert>}
        {defaults.isError && <Alert>{errorMessage(defaults.error)}</Alert>}
        <p>
          <strong className="text-fg">{ca.name}</strong> moves with its keys, certificates and all settings. The CA is briefly unreachable
          during the move. The current CA server deletes its copy as soon as the CA is in operation on the target.
        </p>
        <Select label="Target" required value={node} onChange={(e) => setNode(e.target.value)}>
          {!node && <option value="">No CA server reachable</option>}
          {targets.map((n) => (
            <option key={n.id} value={n.id} disabled={!n.online}>
              {n.name}
              {n.local ? " (on CA Manager)" : n.online ? ` (${n.address})` : " – unreachable"}
            </option>
          ))}
        </Select>
        <TextInput
          label="DNS names and IP addresses"
          required
          value={dnsNames}
          onChange={(e) => setDnsNames(e.target.value)}
          hint={
            <>
              Clients reach the CA under these names; the first one forms the CA URL.
              {suggested && !names.includes(suggested) && (
                <>
                  {" "}
                  <button type="button" className={linkClass} onClick={() => setDnsNames([suggested, ...names].join(", "))}>
                    Put {suggested} first
                  </button>
                </>
              )}
            </>
          }
        />
        <TextInput
          label="Port"
          type="number"
          min={1024}
          max={65535}
          value={port}
          onChange={(e) => setPort(e.target.value)}
          hint={d ? `Leave empty to assign one automatically. The range on the target is ${d.portMin}–${d.portMax}.` : undefined}
        />
        <Alert tone="warning">
          If a DNS name still points to the current server, you have to change it yourself afterwards. If the name and port stay the same, clients need no
          changes.
        </Alert>
      </form>
    </Modal>
  );
}

const phaseText: Record<CAMove["phase"], string> = {
  copy: "The CA stays stopped until you continue or cancel the move.",
  activate: "It is not yet known whether the CA is already in operation on the target.",
  cleanup: "The CA is in operation on the target. Only the locked copy on the previous CA server still has to be deleted.",
  unknown: "This CA is locked for a move CA Manager does not know about. Canceling unlocks it if it is not in operation anywhere else.",
};

/** State of a move; shows the result once after it ends. */
export function MoveStatus({ ca }: { ca: CA }) {
  const isAdmin = useAuth().user?.role === "admin";
  const action = useMoveAction(ca);
  const m = ca.move;
  // Remembers the target while the move is open.
  const [target, setTarget] = useState<{ id: string; name: string } | null>(null);
  if (m?.target && m.target.id !== target?.id) setTarget(m.target);

  if (!m) {
    if (!target || nodeId(ca) !== target.id) return null;
    return (
      <div className="mb-4">
        <Alert tone="success">
          The CA has moved: {target.name}, <span className="font-mono text-xs">{ca.url}</span>. Check that its DNS names point to this server.
        </Alert>
      </div>
    );
  }
  if (m.running) {
    return (
      <div className="mb-4">
        <Alert tone="info">
          The CA is moving: {m.source?.name} → {m.target?.name}
          {m.phase === "copy" && m.progress ? ` (${m.progress}% transferred)` : ""}. It is locked until the move is complete.
        </Alert>
      </div>
    );
  }
  return (
    <div className="mb-4">
      <Alert tone="warning">
        {m.phase !== "unknown" && (
          <p className="font-medium">
            Move interrupted: {m.source?.name} → {m.target?.name}
          </p>
        )}
        {m.error && <p>{m.error}</p>}
        <p>{m.phase === "copy" && isUp(ca.status) ? "The CA continues to run on the previous CA server." : phaseText[m.phase]}</p>
        {action.isError && <p className="mt-2 text-danger">{errorMessage(action.error)}</p>}
        {isAdmin && (
          <div className="mt-2 flex gap-2">
            {m.phase !== "unknown" && (
              <Button size="sm" loading={action.isPending && action.variables.op === "/resume"} disabled={action.isPending} onClick={() => action.mutate({ op: "/resume" })}>
                Continue move
              </Button>
            )}
            {m.phase !== "cleanup" && (
              <Button
                size="sm"
                variant="secondary"
                loading={action.isPending && action.variables.op === "/abort"}
                disabled={action.isPending}
                onClick={() => action.mutate({ op: "/abort" })}
              >
                Cancel move
              </Button>
            )}
          </div>
        )}
      </Alert>
    </div>
  );
}
