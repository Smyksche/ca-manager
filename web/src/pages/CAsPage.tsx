import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router";
import { api, errorMessage, formatDate, keyTypeLabel, type CA } from "../api";
import { useAuth } from "../auth";
import { CAStatusBadge, Expiry, isBusy, isUp } from "../components/ca";
import { Alert, Button, Card, EmptyState, Loading, PageHeader, Tabs, cx, linkClass, table } from "../components/ui";

export const casKey = ["cas"] as const;

export function caDetailKey(id: string) {
  return [...casKey, "detail", id] as const;
}

export function caConfigKey(id: string) {
  return [...casKey, "config", id] as const;
}

export function useCAs(archived = false) {
  return useQuery({
    queryKey: [...casKey, { archived }],
    queryFn: () => api.get<{ items: CA[] }>(`/cas${archived ? "?archived=true" : ""}`).then((r) => r.items),
    refetchInterval: (q) => (q.state.data?.some((c) => isBusy(c.status) || c.move?.running) ? 2000 : 10000),
  });
}

export default function CAsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const navigate = useNavigate();
  const [tab, setTab] = useState<"active" | "archived">("active");
  const cas = useCAs(tab === "archived");
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);

  const action = useMutation({
    mutationFn: ({ id, op }: { id: string; op: "start" | "stop" }) => api.post(`/cas/${id}/${op}`),
    onMutate: () => setError(null),
    onError: (err) => setError(errorMessage(err)),
    onSettled: () => void qc.invalidateQueries({ queryKey: casKey }),
  });

  const showNode = !!cas.data?.some((c) => c.node);

  return (
    <>
      <PageHeader
        title="Certificate authorities"
        description="Each CA has its own port and its own database."
        actions={isAdmin && <Button onClick={() => navigate("/cas/new")}>Create CA</Button>}
      />

      <Tabs
        value={tab}
        onChange={setTab}
        items={[
          ["active", "Active"],
          ["archived", "Archive"],
        ]}
      />

      {error && (
        <div className="mb-4">
          <Alert>{error}</Alert>
        </div>
      )}

      <Card className="overflow-hidden">
        {cas.isPending ? (
          <Loading />
        ) : cas.isError ? (
          <div className="p-4">
            <Alert>{errorMessage(cas.error)}</Alert>
          </div>
        ) : cas.data.length === 0 ? (
          <EmptyState title={tab === "active" ? "No CA created yet" : "The archive is empty"}>
            {tab === "active" && isAdmin ? (
              <Link to="/cas/new" className={linkClass}>
                Create your first CA
              </Link>
            ) : tab === "archived" ? (
              "Archived CAs are stopped and can be restored or permanently deleted."
            ) : null}
          </EmptyState>
        ) : (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead className={table.thead}>
                <tr>
                  <th className={table.th}>Name</th>
                  <th className={table.th}>Status</th>
                  {showNode && <th className={table.th}>CA server</th>}
                  <th className={table.th}>URL</th>
                  <th className={table.th}>Key</th>
                  <th className={table.th}>{tab === "active" ? "Intermediate valid until" : "Archived on"}</th>
                  {isAdmin && tab === "active" && (
                    <th className={cx(table.th, "text-right")}>
                      <span className="sr-only">Actions</span>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody className={table.tbody}>
                {cas.data.map((ca) => (
                  <tr key={ca.id} className={table.tr}>
                    <td className={table.td}>
                      <Link to={`/cas/${ca.id}`} className="font-medium text-fg hover:underline hover:underline-offset-4">
                        {ca.name}
                      </Link>
                      {ca.description && <div className="max-w-xs truncate text-xs text-fg-subtle">{ca.description}</div>}
                    </td>
                    <td className={cx(table.td, "whitespace-nowrap")}>
                      <CAStatusBadge status={ca.status} archived={!!ca.archivedAt} move={ca.move} />
                    </td>
                    {showNode && <td className={cx(table.td, "whitespace-nowrap text-fg-muted")}>{ca.node?.name ?? "Local"}</td>}
                    <td className={cx(table.td, "font-mono text-xs whitespace-nowrap text-fg-muted")}>{ca.url}</td>
                    <td className={cx(table.td, "whitespace-nowrap text-fg-muted")}>{keyTypeLabel[ca.keyType] ?? ca.keyType}</td>
                    <td className={cx(table.td, "whitespace-nowrap")}>
                      {tab === "active" ? (
                        <Expiry value={ca.intermediateNotAfter} />
                      ) : (
                        <span className="tabular text-fg-muted">{formatDate(ca.archivedAt)}</span>
                      )}
                    </td>
                    {isAdmin && tab === "active" && (
                      <td className={cx(table.td, "text-right whitespace-nowrap")}>
                        {isUp(ca.status) ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={isBusy(ca.status)}
                            loading={action.isPending && action.variables?.id === ca.id}
                            onClick={() => action.mutate({ id: ca.id, op: "stop" })}
                          >
                            Stop
                          </Button>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={isBusy(ca.status) || !!ca.move || ca.status.state === "unreachable"}
                            loading={action.isPending && action.variables?.id === ca.id}
                            onClick={() => action.mutate({ id: ca.id, op: "start" })}
                          >
                            Start
                          </Button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
