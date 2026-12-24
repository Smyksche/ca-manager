import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, errorMessage, formatDate, MIN_PASSWORD_LENGTH, roleLabel, type Role, type User } from "../api";
import { useAuth } from "../auth";
import { Alert, Badge, Button, Card, Loading, Modal, PageHeader, Select, TextInput, cx, table } from "../components/ui";

const usersKey = ["users"] as const;

export default function UsersPage() {
  const { user: me } = useAuth();
  const qc = useQueryClient();
  const users = useQuery({
    queryKey: usersKey,
    queryFn: () => api.get<{ items: User[] }>("/users").then((r) => r.items),
  });

  const [createOpen, setCreateOpen] = useState(false);
  const [pwTarget, setPwTarget] = useState<User | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<User | null>(null);
  const [rowError, setRowError] = useState<string | null>(null);

  const update = useMutation({
    mutationFn: ({ id, body }: { id: number; body: Partial<{ role: Role; disabled: boolean }> }) =>
      api.patch<{ user: User }>(`/users/${id}`, body),
    onSuccess: () => {
      setRowError(null);
      void qc.invalidateQueries({ queryKey: usersKey });
    },
    onError: (err) => setRowError(errorMessage(err)),
  });

  return (
    <>
      <PageHeader
        title="Users"
        description="Accounts for the web interface. Administrators can do everything, viewers have read-only access."
        actions={<Button onClick={() => setCreateOpen(true)}>Create user</Button>}
      />

      {rowError && (
        <div className="mb-4">
          <Alert>{rowError}</Alert>
        </div>
      )}

      <Card className="overflow-hidden">
        {users.isPending ? (
          <Loading />
        ) : users.isError ? (
          <div className="p-4">
            <Alert>{errorMessage(users.error)}</Alert>
          </div>
        ) : (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead className={table.thead}>
                <tr>
                  <th className={table.th}>Username</th>
                  <th className={table.th}>Source</th>
                  <th className={table.th}>Role</th>
                  <th className={table.th}>Status</th>
                  <th className={table.th}>Last sign-in</th>
                  <th className={cx(table.th, "text-right")}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className={table.tbody}>
                {users.data.map((u) => {
                  const self = u.id === me?.id;
                  return (
                    <tr key={u.id} className={cx(table.tr, "text-fg-muted")}>
                      <td className={cx(table.td, "font-medium text-fg")}>
                        {u.username}
                        {self && <span className="ml-2 text-xs font-normal text-fg-subtle">(you)</span>}
                        {u.displayName && u.displayName !== u.username && (
                          <span className="block text-xs font-normal text-fg-subtle">{u.displayName}</span>
                        )}
                      </td>
                      <td className={cx(table.td, "whitespace-nowrap")}>{u.source ? u.source.name : "Local"}</td>
                      <td className={table.td}>
                        <div className="w-40">
                          <Select
                            aria-label={`Role of ${u.username}`}
                            value={u.role}
                            disabled={self || !!u.source || update.isPending}
                            title={
                              u.source
                                ? `The role is derived from the groups in ${u.source.name}.`
                                : self
                                  ? "You cannot change your own role."
                                  : undefined
                            }
                            className="h-7"
                            onChange={(e) => update.mutate({ id: u.id, body: { role: e.target.value as Role } })}
                          >
                            <option value="admin">{roleLabel.admin}</option>
                            <option value="viewer">{roleLabel.viewer}</option>
                            {u.role === "user" && <option value="user">{roleLabel.user}</option>}
                          </Select>
                        </div>
                      </td>
                      <td className={table.td}>{u.disabled ? <Badge tone="gray" dot>Disabled</Badge> : <Badge tone="green">Active</Badge>}</td>
                      <td className={cx(table.td, "tabular whitespace-nowrap")}>{formatDate(u.lastLoginAt)}</td>
                      <td className={table.td}>
                        <div className="flex justify-end gap-2">
                          {!u.source && (
                            <Button size="sm" variant="secondary" onClick={() => setPwTarget(u)}>
                              Password
                            </Button>
                          )}
                          {!self && (
                            <>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={update.isPending}
                                onClick={() => update.mutate({ id: u.id, body: { disabled: !u.disabled } })}
                              >
                                {u.disabled ? "Enable" : "Disable"}
                              </Button>
                              <Button size="sm" variant="danger-subtle" onClick={() => setDeleteTarget(u)}>
                                Delete
                              </Button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <CreateUserModal open={createOpen} onClose={() => setCreateOpen(false)} />
      <ResetPasswordModal target={pwTarget} onClose={() => setPwTarget(null)} />
      <DeleteUserModal target={deleteTarget} onClose={() => setDeleteTarget(null)} />
    </>
  );
}

function CreateUserModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const create = useMutation({
    mutationFn: () => api.post<{ user: User }>("/users", { username, password, role }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: usersKey });
      close();
    },
  });

  function close() {
    setUsername("");
    setPassword("");
    setRole("viewer");
    create.reset();
    onClose();
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    create.mutate();
  }

  return (
    <Modal
      open={open}
      title="Create user"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button type="submit" form="create-user" loading={create.isPending}>
            Create
          </Button>
        </>
      }
    >
      <form id="create-user" onSubmit={submit} className="space-y-4">
        {create.isError && <Alert>{errorMessage(create.error)}</Alert>}
        <TextInput label="Username" required autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />
        <TextInput
          label="Password"
          type="password"
          required
          autoComplete="new-password"
          minLength={MIN_PASSWORD_LENGTH}
          hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <Select label="Role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          <option value="viewer">{roleLabel.viewer}</option>
          <option value="admin">{roleLabel.admin}</option>
        </Select>
      </form>
    </Modal>
  );
}

function ResetPasswordModal({ target, onClose }: { target: User | null; onClose: () => void }) {
  const [password, setPassword] = useState("");
  const reset = useMutation({
    mutationFn: () => api.patch<{ user: User }>(`/users/${target!.id}`, { password }),
    onSuccess: () => close(),
  });

  function close() {
    setPassword("");
    reset.reset();
    onClose();
  }

  return (
    <Modal
      open={target !== null}
      title={`Set password for ${target?.username ?? ""}`}
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button type="submit" form="reset-pw" loading={reset.isPending}>
            Set password
          </Button>
        </>
      }
    >
      <form
        id="reset-pw"
        onSubmit={(e) => {
          e.preventDefault();
          reset.mutate();
        }}
        className="space-y-4"
      >
        <p>All active sessions of this user will be ended.</p>
        {reset.isError && <Alert>{errorMessage(reset.error)}</Alert>}
        <TextInput
          label="New password"
          type="password"
          required
          autoComplete="new-password"
          minLength={MIN_PASSWORD_LENGTH}
          hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </form>
    </Modal>
  );
}

function DeleteUserModal({ target, onClose }: { target: User | null; onClose: () => void }) {
  const qc = useQueryClient();
  const del = useMutation({
    mutationFn: () => api.del(`/users/${target!.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: usersKey });
      close();
    },
  });

  function close() {
    del.reset();
    onClose();
  }

  return (
    <Modal
      open={target !== null}
      title="Delete user"
      onClose={close}
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button variant="danger" loading={del.isPending} onClick={() => del.mutate()}>
            Delete permanently
          </Button>
        </>
      }
    >
      {del.isError && <Alert>{errorMessage(del.error)}</Alert>}
      <p>
        Delete <strong className="text-fg">{target?.username}</strong>? This cannot
        be undone. Audit log entries are kept.
      </p>
    </Modal>
  );
}
