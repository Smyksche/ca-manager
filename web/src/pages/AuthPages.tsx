import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, errorMessage, MIN_PASSWORD_LENGTH, type IdpType, type User } from "../api";
import { useAuth } from "../auth";
import { Logo } from "../components/Layout";
import { Alert, Button, Card, TextInput, buttonClass } from "../components/ui";

function AuthShell({ title, subtitle, children }: { title: string; subtitle?: string; children: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center bg-canvas px-4 py-12">
      <div className="w-full max-w-[22rem]">
        <div className="mb-8 flex justify-center">
          <Logo />
        </div>
        <Card className="px-6 py-6 shadow-sm">
          <h1 className="text-base font-semibold text-fg">{title}</h1>
          {subtitle && <p className="mt-1 text-[13px] leading-relaxed text-fg-subtle">{subtitle}</p>}
          <div className="mt-5">{children}</div>
        </Card>
        <p className="mt-6 text-center text-xs text-fg-subtle">Certificate authority management</p>
      </div>
    </div>
  );
}

// Error codes for sign-in through identity providers (?error=… after the redirect back).
const idpErrors: Record<string, string> = {
  no_access: "Your account does not have access to CA Manager. Please contact an administrator.",
  username_taken: "The username is already taken by another account. Please contact an administrator.",
  disabled: "Your account is disabled.",
  expired: "The sign-in has expired or is invalid. Please try again.",
  not_configured: "This identity provider is not available.",
  idp_error: "Signing in with the identity provider failed. See the audit log for details.",
};

interface AuthProviders {
  providers: { id: string; name: string; type: IdpType }[];
  ldap: boolean;
}

function initialLoginError(): string | null {
  const code = new URLSearchParams(window.location.search).get("error");
  if (!code) return null;
  // Remove the error code from the address bar so that it is gone after a reload.
  window.history.replaceState(null, "", "/");
  return idpErrors[code] ?? idpErrors.idp_error;
}

export function LoginPage() {
  const { setUser } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(initialLoginError);
  const [busy, setBusy] = useState(false);
  const [providers, setProviders] = useState<AuthProviders | null>(null);

  useEffect(() => {
    api
      .get<AuthProviders>("/auth/providers")
      .then(setProviders)
      .catch(() => setProviders({ providers: [], ldap: false }));
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ user: User }>("/auth/login", { username, password });
      setUser(res.user);
    } catch (err) {
      setError(errorMessage(err));
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell title="Sign in" subtitle="Sign in with your account.">
      <form onSubmit={submit} className="space-y-4">
        {error && <Alert>{error}</Alert>}
        <TextInput
          label="Username"
          hint={providers?.ldap ? "Local account or account from your directory service." : undefined}
          autoComplete="username"
          required
          autoFocus
          value={username} onChange={(e) => setUsername(e.target.value)} />
        <TextInput label="Password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        <Button type="submit" loading={busy} className="w-full">
          Sign in
        </Button>
      </form>
      {providers && providers.providers.length > 0 && (
        <>
          <div className="my-5 flex items-center gap-3 text-xs text-fg-subtle">
            <span className="h-px flex-1 bg-line" />
            or
            <span className="h-px flex-1 bg-line" />
          </div>
          <div className="space-y-2">
            {providers.providers.map((p) => (
              <a key={p.id} href={`/api/auth/idp/${encodeURIComponent(p.id)}/start`} className={buttonClass("secondary", "md", "w-full")}>
                Sign in with {p.name}
              </a>
            ))}
          </div>
        </>
      )}
    </AuthShell>
  );
}

export function SetupPage() {
  const { setUser } = useAuth();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("The passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ user: User }>("/setup", { username, password });
      setUser(res.user);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell title="Initial setup" subtitle="Create the first administrator account. You can add more users later under Administration.">
      <form onSubmit={submit} className="space-y-4">
        {error && <Alert>{error}</Alert>}
        <TextInput label="Username" autoComplete="username" required value={username} onChange={(e) => setUsername(e.target.value)} />
        <TextInput
          label="Password"
          type="password"
          autoComplete="new-password"
          required
          minLength={MIN_PASSWORD_LENGTH}
          hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <TextInput label="Repeat password" type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        <Button type="submit" loading={busy} className="w-full">
          Create administrator
        </Button>
      </form>
    </AuthShell>
  );
}
