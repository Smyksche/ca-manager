import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router";
import { api, daysUntil } from "../api";
import { useAuth } from "../auth";
import { CAStatusBadge, Expiry } from "../components/ca";
import { Icon, icons } from "../components/Layout";
import { Badge, Button, Card, CardHeader, EmptyState, Loading, PageHeader, cx, linkClass, table } from "../components/ui";
import { useCAs } from "./CAsPage";

const chevron = "m6 3.5 4.5 4.5L6 12.5";

/** Subtle link with an arrow for card headers. */
export function MoreLink({ to, children }: { to: string; children: string }) {
  return (
    <Link to={to} className="inline-flex items-center gap-1 text-[13px] text-fg-subtle transition-colors hover:text-fg">
      {children}
      <Icon d={chevron} className="size-3.5" />
    </Link>
  );
}

function Stat({ label, value, hint, tone }: { label: string; value: string | number; hint?: string; tone?: "warning" }) {
  return (
    <div className="bg-surface px-4 py-3.5 sm:px-5 sm:py-4">
      <div className="truncate text-[13px] text-fg-subtle">{label}</div>
      <div className={cx("tabular mt-1 text-2xl font-semibold tracking-tight", tone === "warning" ? "text-warning" : "text-fg")}>{value}</div>
      {hint && <div className="mt-0.5 text-xs text-fg-subtle">{hint}</div>}
    </div>
  );
}

export default function DashboardPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const navigate = useNavigate();
  const cas = useCAs();
  const health = useQuery({
    queryKey: ["health"],
    queryFn: () => api.get<{ status: string; version: string }>("/health"),
  });

  const list = cas.data ?? [];
  const running = list.filter((c) => c.status.state === "running").length;
  const problems = list.filter(
    (c) => c.status.state === "unreachable" || c.status.state === "failed" || c.status.state === "crashed" || (c.status.state === "running" && !c.status.healthy),
  ).length;
  const expiring = list.filter((c) => daysUntil(c.intermediateNotAfter) < 90).length;
  const pending = cas.isPending;

  return (
    <>
      <PageHeader
        title="Overview"
        description={`Signed in as ${user?.username}. The state of all certificate authorities at a glance.`}
        actions={isAdmin && <Button onClick={() => navigate("/cas/new")}>Create CA</Button>}
      />

      <Card className="mb-6 grid grid-cols-2 gap-px overflow-hidden bg-line lg:grid-cols-4">
        <Stat label="Certificate authorities" value={pending ? "–" : list.length} />
        <Stat label="Running" value={pending ? "–" : running} hint={pending ? undefined : `${list.length - running} stopped or faulty`} />
        <Stat label="Problems" value={pending ? "–" : problems} tone={problems > 0 ? "warning" : undefined} />
        <Stat
          label="Expiring in < 90 days"
          value={pending ? "–" : expiring}
          hint="Intermediate certificates"
          tone={expiring > 0 ? "warning" : undefined}
        />
      </Card>

      <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,1fr)_18rem]">
        <Card className="overflow-hidden">
          <CardHeader title="Certificate authorities" actions={<MoreLink to="/cas">Show all</MoreLink>} />
          {pending ? (
            <Loading />
          ) : list.length === 0 ? (
            <EmptyState title="No CA created yet">
              {isAdmin && (
                <Link to="/cas/new" className={linkClass}>
                  Create your first CA
                </Link>
              )}
            </EmptyState>
          ) : (
            <div className={table.wrap}>
              <table className={table.table}>
                <thead className={table.thead}>
                  <tr>
                    <th className={table.th}>Name</th>
                    <th className={table.th}>Status</th>
                    <th className={cx(table.th, "hidden xl:table-cell")}>Intermediate valid until</th>
                  </tr>
                </thead>
                <tbody className={table.tbody}>
                  {list.map((ca) => (
                    <tr key={ca.id} className={table.tr}>
                      <td className={table.td}>
                        <Link to={`/cas/${ca.id}`} className="font-medium text-fg hover:underline hover:underline-offset-4">
                          {ca.name}
                        </Link>
                        <div className="font-mono text-xs text-fg-subtle">{ca.url}</div>
                      </td>
                      <td className={table.td}>
                        <CAStatusBadge status={ca.status} />
                      </td>
                      <td className={cx(table.td, "hidden xl:table-cell")}>
                        <Expiry value={ca.intermediateNotAfter} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card>
          <CardHeader title="System" />
          <dl className="space-y-3 px-4 py-3.5 text-[13px]">
            <div className="flex items-center justify-between gap-4">
              <dt className="text-fg-subtle">Status</dt>
              <dd>
                {health.data?.status === "ok" ? <Badge tone="green">Operational</Badge> : <Badge tone="amber">Unknown</Badge>}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4">
              <dt className="text-fg-subtle">Version</dt>
              <dd className="font-mono text-xs text-fg">{health.data?.version ?? "–"}</dd>
            </div>
          </dl>
          {isAdmin && (
            <nav className="border-t border-line p-1.5">
              {(
                [
                  ["/users", icons.users, "Manage users"],
                  ["/audit", icons.log, "View audit log"],
                ] as const
              ).map(([to, icon, label]) => (
                <Link
                  key={to}
                  to={to}
                  className="flex h-8 items-center gap-2.5 rounded-md px-2.5 text-[13px] text-fg-muted transition-colors hover:bg-subtle hover:text-fg"
                >
                  <Icon d={icon} />
                  <span className="flex-1">{label}</span>
                  <Icon d={chevron} className="size-3.5 text-fg-subtle" />
                </Link>
              ))}
            </nav>
          )}
        </Card>
      </div>
    </>
  );
}
