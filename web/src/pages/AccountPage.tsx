import { useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { api, errorMessage, formatDate, idpTypeLabel, MIN_PASSWORD_LENGTH, roleLabel } from "../api";
import { useAuth } from "../auth";
import { Alert, Button, Card, CardHeader, DescItem, DescList, PageHeader, TextInput } from "../components/ui";

export default function AccountPage() {
  const { user } = useAuth();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);

  const change = useMutation({
    mutationFn: () => api.post<void>("/auth/password", { currentPassword: current, newPassword: next }),
    onSuccess: () => {
      setCurrent("");
      setNext("");
      setConfirm("");
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    setLocalError(null);
    if (next !== confirm) {
      setLocalError("The new passwords do not match.");
      return;
    }
    change.mutate();
  }

  if (!user) return null;

  return (
    <>
      <PageHeader title="My account" description="Your account details and password." />
      <div className="grid items-start gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Account" />
          <DescList>
            <DescItem label="Username">{user.username}</DescItem>
            {user.displayName && <DescItem label="Name">{user.displayName}</DescItem>}
            {user.email && <DescItem label="Email">{user.email}</DescItem>}
            <DescItem label="Role">{roleLabel[user.role]}</DescItem>
            <DescItem label="Source">{user.source ? `${user.source.name} (${idpTypeLabel[user.source.type]})` : "Local account"}</DescItem>
            <DescItem label="Created">
              <span className="tabular">{formatDate(user.createdAt)}</span>
            </DescItem>
            <DescItem label="Last sign-in">
              <span className="tabular">{formatDate(user.lastLoginAt)}</span>
            </DescItem>
          </DescList>
        </Card>

        {user.source ? (
          <Card>
            <CardHeader title="Password" />
            <p className="p-4 text-sm text-fg-muted">
              Your password, role and groups are managed by {user.source.name}. Changes made there take effect the next time you sign in.
            </p>
          </Card>
        ) : (
          <Card>
            <CardHeader title="Change password" description="This signs you out of your other sessions." />
            <form onSubmit={submit} className="space-y-4 p-4">
              {localError && <Alert>{localError}</Alert>}
              {change.isError && <Alert>{errorMessage(change.error)}</Alert>}
              {change.isSuccess && <Alert tone="success">Password changed.</Alert>}
              <TextInput label="Current password" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
              <TextInput
                label="New password"
                type="password"
                autoComplete="new-password"
                required
                minLength={MIN_PASSWORD_LENGTH}
                hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
                value={next}
                onChange={(e) => setNext(e.target.value)}
              />
              <TextInput label="Repeat new password" type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
              <div className="flex justify-end">
                <Button type="submit" loading={change.isPending}>
                  Change password
                </Button>
              </div>
            </form>
          </Card>
        )}
      </div>
    </>
  );
}
