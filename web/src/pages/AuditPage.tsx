import { useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { api, errorMessage, formatDate, type AuditEntry } from "../api";
import { Alert, Badge, Button, Card, EmptyState, Loading, PageHeader, Select, cx, inputClass, table } from "../components/ui";
import { useNodes } from "./NodesPage";

const PAGE_SIZE = 50;

const actionLabels: Record<string, string> = {
  "system.setup": "Initial setup",
  "system.bootstrap_admin": "Initial admin (environment)",
  "auth.login": "Sign-in",
  "auth.logout": "Sign-out",
  "auth.password_change": "Password changed",
  "user.create": "User created",
  "user.update": "User updated",
  "user.delete": "User deleted",
  "idp.create": "Identity provider created",
  "idp.update": "Identity provider updated",
  "idp.delete": "Identity provider deleted",
  "node.pair": "CA server paired",
  "node.update": "CA server updated",
  "node.remove": "CA server removed",
  "ca.create": "CA created",
  "ca.update": "CA updated",
  "ca.start": "CA started",
  "ca.stop": "CA stopped",
  "ca.restart": "CA restarted",
  "ca.archive": "CA archived",
  "ca.restore": "CA restored",
  "ca.move": "CA moved",
  "ca.move_abort": "Move canceled",
  "ca.delete": "CA deleted",
  "ca.backup": "CA backup",
  "ca.config_update": "CA configuration updated",
  "ca.provisioner_create": "Provisioner created",
  "ca.provisioner_update": "Provisioner updated",
  "ca.provisioner_delete": "Provisioner deleted",
  "ca.webhook_create": "Webhook created",
  "ca.webhook_update": "Webhook updated",
  "ca.webhook_delete": "Webhook deleted",
  "ca.policy_update": "Policy saved",
  "ca.policy_delete": "Policy removed",
  "ca.cert_issue": "Certificate issued",
  "ca.cert_revoke": "Certificate revoked",
  "ca.ssh_enable": "SSH enabled",
  "ca.ssh_issue": "SSH certificate issued",
  "ca.ssh_revoke": "SSH certificate revoked",
};

const actionFilters = [
  { value: "", label: "All actions" },
  { value: "auth.", label: "Sign-in & account" },
  { value: "user.", label: "User administration" },
  { value: "idp.", label: "Identity providers" },
  { value: "ca.", label: "Certificate authorities" },
  { value: "node.", label: "CA servers" },
  { value: "system.", label: "System" },
];

function summarizeDetails(d?: Record<string, unknown>): string {
  if (!d) return "";
  return Object.entries(d)
    .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
    .join(", ");
}

export default function AuditPage() {
  const hasNodes = !!useNodes().data?.length;
  const [page, setPage] = useState(0);
  const [action, setAction] = useState("");
  const [userFilter, setUserFilter] = useState("");
  const [userQuery, setUserQuery] = useState("");

  const params = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(page * PAGE_SIZE) });
  if (action) params.set("action", action);
  if (userQuery) params.set("user", userQuery);

  const audit = useQuery({
    queryKey: ["audit", page, action, userQuery],
    queryFn: () => api.get<{ items: AuditEntry[]; total: number }>(`/audit?${params}`),
    placeholderData: keepPreviousData,
  });

  const total = audit.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <>
      <PageHeader title="Audit log" description="All security-relevant actions, newest first." />

      <Card className="overflow-hidden">
        <form
          className="flex flex-wrap items-center gap-3 border-b border-line p-3"
          onSubmit={(e) => {
            e.preventDefault();
            setPage(0);
            setUserQuery(userFilter.trim());
          }}
        >
          <div className="w-56">
            <Select
              aria-label="Action"
              value={action}
              onChange={(e) => {
                setAction(e.target.value);
                setPage(0);
              }}
            >
              {actionFilters.filter((f) => f.value !== "node." || hasNodes).map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </Select>
          </div>
          <div className="w-56">
            <input
              aria-label="User"
              placeholder="Username (exact)"
              value={userFilter}
              onChange={(e) => setUserFilter(e.target.value)}
              className={cx(inputClass, "h-8")}
            />
          </div>
          <Button type="submit" variant="secondary">
            Filter
          </Button>
        </form>
        {audit.isPending ? (
          <Loading />
        ) : audit.isError ? (
          <div className="p-4">
            <Alert>{errorMessage(audit.error)}</Alert>
          </div>
        ) : audit.data.items.length === 0 ? (
          <EmptyState title="No entries">There are no entries for these filters.</EmptyState>
        ) : (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead className={table.thead}>
                <tr>
                  <th className={table.th}>Time</th>
                  <th className={table.th}>User</th>
                  <th className={table.th}>Action</th>
                  <th className={table.th}>Result</th>
                  <th className={table.th}>IP</th>
                  <th className={table.th}>Details</th>
                </tr>
              </thead>
              <tbody className={table.tbody}>
                {audit.data.items.map((e) => (
                  <tr key={e.id} className={cx(table.tr, "align-top text-fg-muted")}>
                    <td className={cx(table.td, "tabular whitespace-nowrap")}>{formatDate(e.time, true)}</td>
                    <td className={cx(table.td, "whitespace-nowrap")}>{e.username || "–"}</td>
                    <td className={cx(table.td, "whitespace-nowrap")}>
                      <span title={e.action}>{actionLabels[e.action] ?? e.action}</span>
                    </td>
                    <td className={table.td}>{e.success ? <Badge tone="green">Success</Badge> : <Badge tone="red">Failed</Badge>}</td>
                    <td className={cx(table.td, "font-mono text-xs whitespace-nowrap")}>{e.ip || "–"}</td>
                    <td className={cx(table.td, "max-w-md font-mono text-xs break-words text-fg-subtle")}>
                      {summarizeDetails(e.details)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex items-center justify-between border-t border-line px-4 py-2.5 text-[13px] text-fg-subtle">
          <span className="tabular">
            {total} {total === 1 ? "entry" : "entries"} · Page {page + 1} of {pages}
          </span>
          <div className="flex gap-2">
            <Button size="sm" variant="secondary" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>
              Previous
            </Button>
            <Button size="sm" variant="secondary" disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)}>
              Next
            </Button>
          </div>
        </div>
      </Card>
    </>
  );
}
