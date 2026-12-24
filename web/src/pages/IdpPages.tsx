import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import {
  api,
  errorMessage,
  formatDate,
  idpTypeLabel,
  roleLabel,
  type IdentityProvider,
  type IdpTestResult,
  type IdpType,
} from "../api";
import { CopyValue } from "../components/ca";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  DescItem,
  DescList,
  EmptyState,
  Loading,
  Modal,
  PageHeader,
  Section,
  Segmented,
  Select,
  TextArea,
  TextInput,
  cx,
  table,
} from "../components/ui";

type Config = Record<string, unknown>;

const typeDescriptions: Record<IdpType, string> = {
  oidc: "Keycloak, Microsoft Entra ID, ADFS, Authentik and others. Sign-in via redirect, signed ID token.",
  oauth2: "For providers without OpenID Connect. The identity comes from the userinfo endpoint.",
  ldap: "Active Directory, OpenLDAP, FreeIPA. Sign-in with username and password in the regular form.",
};

const defaults: Record<IdpType, Config> = {
  oidc: {
    issuer: "",
    clientId: "",
    scopes: ["openid", "profile", "email"],
    usernameClaim: "preferred_username",
    nameClaim: "name",
    emailClaim: "email",
    groupsClaim: "groups",
    useUserinfo: false,
    caCertPem: "",
    insecureSkipVerify: false,
    adminGroups: [],
    viewerGroups: [],
    userGroups: [],
    defaultRole: "",
  },
  oauth2: {
    authUrl: "",
    tokenUrl: "",
    userinfoUrl: "",
    clientId: "",
    scopes: [],
    idField: "sub",
    usernameField: "preferred_username",
    nameField: "name",
    emailField: "email",
    groupsField: "",
    caCertPem: "",
    insecureSkipVerify: false,
    adminGroups: [],
    viewerGroups: [],
    defaultRole: "",
  },
  ldap: {
    url: "",
    startTls: false,
    allowInsecure: false,
    bindDn: "",
    userBaseDn: "",
    userFilter: "(uid={username})",
    usernameAttr: "uid",
    idAttr: "entryUUID",
    nameAttr: "cn",
    emailAttr: "mail",
    groupMode: "memberof",
    nestedGroups: false,
    groupBaseDn: "",
    groupFilter: "",
    caCertPem: "",
    insecureSkipVerify: false,
    adminGroups: [],
    viewerGroups: [],
    defaultRole: "",
  },
};

const ldapPresets: Record<"ad" | "openldap", Config> = {
  ad: {
    userFilter: "(&(objectClass=user)(sAMAccountName={username}))",
    usernameAttr: "sAMAccountName",
    idAttr: "objectGUID",
    nameAttr: "displayName",
    emailAttr: "mail",
    groupMode: "memberof",
    nestedGroups: true,
    groupFilter: "",
  },
  openldap: {
    userFilter: "(&(objectClass=inetOrgPerson)(uid={username}))",
    usernameAttr: "uid",
    idAttr: "entryUUID",
    nameAttr: "cn",
    emailAttr: "mail",
    groupMode: "search",
    nestedGroups: false,
    groupFilter: "(&(objectClass=groupOfNames)(member={dn}))",
  },
};

function isIdpType(t: string | null): t is IdpType {
  return t === "oidc" || t === "oauth2" || t === "ldap";
}

// ---- List -------------------------------------------------------------------

export function IdpsPage() {
  const navigate = useNavigate();
  const [chooseOpen, setChooseOpen] = useState(false);
  const idps = useQuery({
    queryKey: ["idps"],
    queryFn: () => api.get<{ items: IdentityProvider[]; publicUrl: string }>("/idps"),
  });

  return (
    <>
      <PageHeader
        title="Identity providers"
        description="Sign-in through Keycloak, Active Directory and other directories. Users are created when they first sign in; their role is derived from their groups."
        actions={<Button onClick={() => setChooseOpen(true)}>Add provider</Button>}
      />

      {idps.data && !idps.data.publicUrl && (
        <div className="mb-4">
          <Alert tone="warning">
            The public address is not set (<code className="font-mono text-xs">CA_MANAGER_PUBLIC_URL</code>). Without it,
            sign-in through OpenID Connect and OAuth 2.0 does not work; LDAP is not affected.
          </Alert>
        </div>
      )}

      <Card className="overflow-hidden">
        {idps.isPending ? (
          <Loading />
        ) : idps.isError ? (
          <div className="p-4">
            <Alert>{errorMessage(idps.error)}</Alert>
          </div>
        ) : idps.data.items.length === 0 ? (
          <EmptyState title="No identity providers yet">
            Until then, all users sign in with local accounts. Local accounts remain available afterwards for emergency access.
          </EmptyState>
        ) : (
          <div className={table.wrap}>
            <table className={table.table}>
              <thead className={table.thead}>
                <tr>
                  <th className={table.th}>Name</th>
                  <th className={table.th}>Type</th>
                  <th className={table.th}>Status</th>
                  <th className={cx(table.th, "text-right")}>Users</th>
                  <th className={table.th}>Updated</th>
                </tr>
              </thead>
              <tbody className={table.tbody}>
                {idps.data.items.map((p) => (
                  <tr key={p.id} className={cx(table.tr, "cursor-pointer text-fg-muted")} onClick={() => navigate(`/idps/${p.id}`)}>
                    <td className={cx(table.td, "font-medium text-fg")}>
                      <Link to={`/idps/${p.id}`} className="hover:underline" onClick={(e) => e.stopPropagation()}>
                        {p.name}
                      </Link>
                    </td>
                    <td className={cx(table.td, "whitespace-nowrap")}>{idpTypeLabel[p.type]}</td>
                    <td className={table.td}>{p.enabled ? <Badge tone="green">Active</Badge> : <Badge dot>Disabled</Badge>}</td>
                    <td className={cx(table.td, "tabular text-right")}>{p.userCount}</td>
                    <td className={cx(table.td, "tabular whitespace-nowrap")}>{formatDate(p.updatedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Modal open={chooseOpen} title="Add provider" onClose={() => setChooseOpen(false)}>
        <div className="space-y-2">
          {(Object.keys(idpTypeLabel) as IdpType[]).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => navigate(`/idps/new?type=${t}`)}
              className="block w-full rounded-md border border-line px-3 py-2.5 text-left transition-colors hover:bg-subtle/60"
            >
              <span className="block text-sm font-medium text-fg">{idpTypeLabel[t]}</span>
              <span className="block text-[13px] text-fg-subtle">{typeDescriptions[t]}</span>
            </button>
          ))}
        </div>
      </Modal>
    </>
  );
}

// ---- Edit -------------------------------------------------------------------

export function IdpEditPage() {
  const { id = "new" } = useParams();
  const [params] = useSearchParams();
  const isNew = id === "new";
  const typeParam = params.get("type");
  const existing = useQuery({
    queryKey: ["idps", id],
    queryFn: () => api.get<{ idp: IdentityProvider; publicUrl: string }>(`/idps/${id}`),
    enabled: !isNew,
  });
  const listMeta = useQuery({
    queryKey: ["idps"],
    queryFn: () => api.get<{ items: IdentityProvider[]; publicUrl: string }>("/idps"),
    enabled: isNew,
  });

  if (isNew) {
    if (!isIdpType(typeParam)) return <EmptyState title="Unknown provider type">Please choose the type in the overview.</EmptyState>;
    if (listMeta.isPending) return <Loading />;
    return <IdpForm key="new" type={typeParam} publicUrl={listMeta.data?.publicUrl ?? ""} />;
  }
  if (existing.isPending) return <Loading />;
  if (existing.isError) return <Alert>{errorMessage(existing.error)}</Alert>;
  return <IdpForm key={existing.data.idp.updatedAt} idp={existing.data.idp} type={existing.data.idp.type} publicUrl={existing.data.publicUrl} />;
}

function linesToList(v: string): string[] {
  return v
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function IdpForm({ idp, type, publicUrl }: { idp?: IdentityProvider; type: IdpType; publicUrl: string }) {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [name, setName] = useState(idp?.name ?? "");
  const [enabled, setEnabled] = useState(idp?.enabled ?? true);
  const [position, setPosition] = useState(String(idp?.position ?? 0));
  const [config, setConfig] = useState<Config>({ ...defaults[type], ...(idp?.config ?? {}) });
  const [secret, setSecret] = useState("");
  const [secretAction, setSecretAction] = useState<"keep" | "set" | "clear">(idp?.hasSecret ? "keep" : "set");
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (!saved) return;
    const t = setTimeout(() => setSaved(false), 4000);
    return () => clearTimeout(t);
  }, [saved]);

  const set = (k: string, v: unknown) => setConfig((c) => ({ ...c, [k]: v }));
  const str = (k: string) => (typeof config[k] === "string" ? (config[k] as string) : "");
  const bool = (k: string) => config[k] === true;
  const list = (k: string) => (Array.isArray(config[k]) ? (config[k] as string[]) : []);

  function secretPayload(): string | null | undefined {
    if (secretAction === "keep") return undefined;
    if (secretAction === "clear") return "";
    return secret === "" && !idp ? undefined : secret;
  }

  const save = useMutation({
    mutationFn: () => {
      const body = { type, name, enabled, position: Number(position) || 0, config, secret: secretPayload() };
      return idp
        ? api.put<{ idp: IdentityProvider }>(`/idps/${idp.id}`, body)
        : api.post<{ idp: IdentityProvider }>("/idps", body);
    },
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: ["idps"] });
      void qc.invalidateQueries({ queryKey: ["users"] });
      setSaved(true);
      if (!idp) navigate(`/idps/${res.idp.id}`, { replace: true });
    },
  });

  const del = useMutation({
    mutationFn: () => api.del(`/idps/${idp!.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["idps"] });
      void qc.invalidateQueries({ queryKey: ["users"] });
      navigate("/idps", { replace: true });
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    save.mutate();
  }

  const secretLabel = type === "ldap" ? "Service account password" : "Client secret";

  return (
    <>
      <PageHeader
        back={{ to: "/idps", label: "Identity providers" }}
        title={idp ? idp.name : `Add ${idpTypeLabel[type]}`}
        description={typeDescriptions[type]}
        meta={
          idp && (
            <>
              <Badge>{idpTypeLabel[type]}</Badge>
              {idp.enabled ? <Badge tone="green">Active</Badge> : <Badge dot>Disabled</Badge>}
              <span className="text-[13px] text-fg-subtle">
                {idp.userCount} {idp.userCount === 1 ? "user" : "users"}
              </span>
            </>
          )
        }
      />

      <form onSubmit={submit} className="space-y-6">
        <Card className="p-5">
          {save.isError && (
            <div className="mb-6">
              <Alert>{errorMessage(save.error)}</Alert>
            </div>
          )}

          <Section title="General" description="The name appears on the sign-in page, e.g. “Sign in with Keycloak”.">
            <TextInput label="Name" required maxLength={64} value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Keycloak" />
            <div className="w-32">
              <TextInput
                label="Order"
                type="number"
                value={position}
                onChange={(e) => setPosition(e.target.value)}
                hint="Lower = further up."
              />
            </div>
            <Checkbox
              label="Active"
              description="Disabled providers do not allow sign-in; active sessions of their users end immediately."
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
          </Section>

          {type === "oidc" && (
            <>
              <Section title="Connection" description="CA Manager determines the endpoints through the issuer's discovery document.">
                <TextInput
                  label="Issuer URL"
                  required
                  placeholder="https://sso.example.com/realms/internal"
                  value={str("issuer")}
                  onChange={(e) => set("issuer", e.target.value)}
                />
                <TextInput label="Client ID" required value={str("clientId")} onChange={(e) => set("clientId", e.target.value)} />
                <SecretField label={secretLabel} hasSecret={!!idp?.hasSecret} action={secretAction} onAction={setSecretAction} value={secret} onChange={setSecret} />
                <TextInput
                  label="Scopes"
                  value={list("scopes").join(" ")}
                  onChange={(e) => set("scopes", e.target.value.split(/\s+/).filter(Boolean))}
                  hint="Separated by spaces. openid is always requested."
                />
                <RedirectURI publicUrl={publicUrl} uri={idp?.redirectUri} />
              </Section>
              <Section title="Claims" description="Which ID token claims provide the username, name, email and groups. Dots allow paths such as realm_access.roles.">
                <div className="grid gap-4 sm:grid-cols-2">
                  <TextInput label="Username claim" value={str("usernameClaim")} onChange={(e) => set("usernameClaim", e.target.value)} />
                  <TextInput label="Groups claim" value={str("groupsClaim")} onChange={(e) => set("groupsClaim", e.target.value)} />
                  <TextInput label="Name claim" value={str("nameClaim")} onChange={(e) => set("nameClaim", e.target.value)} />
                  <TextInput label="Email claim" value={str("emailClaim")} onChange={(e) => set("emailClaim", e.target.value)} />
                </div>
                <Checkbox
                  label="Query the userinfo endpoint"
                  description="Adds missing claims if the provider does not include groups in the ID token."
                  checked={bool("useUserinfo")}
                  onChange={(e) => set("useUserinfo", e.target.checked)}
                />
              </Section>
            </>
          )}

          {type === "oauth2" && (
            <>
              <Section title="Connection" description="Authorization code with PKCE. Without a signed ID token, security depends on TLS and the token endpoint.">
                <TextInput label="Authorization URL" required value={str("authUrl")} onChange={(e) => set("authUrl", e.target.value)} />
                <TextInput label="Token URL" required value={str("tokenUrl")} onChange={(e) => set("tokenUrl", e.target.value)} />
                <TextInput label="Userinfo URL" required value={str("userinfoUrl")} onChange={(e) => set("userinfoUrl", e.target.value)} />
                <TextInput label="Client ID" required value={str("clientId")} onChange={(e) => set("clientId", e.target.value)} />
                <SecretField label={secretLabel} hasSecret={!!idp?.hasSecret} action={secretAction} onAction={setSecretAction} value={secret} onChange={setSecret} />
                <TextInput
                  label="Scopes"
                  value={list("scopes").join(" ")}
                  onChange={(e) => set("scopes", e.target.value.split(/\s+/).filter(Boolean))}
                  hint="Separated by spaces."
                />
                <RedirectURI publicUrl={publicUrl} uri={idp?.redirectUri} />
              </Section>
              <Section title="Fields" description="Where the userinfo endpoint's response contains the details. Dots allow paths such as data.login.">
                <div className="grid gap-4 sm:grid-cols-2">
                  <TextInput label="Unique ID field" value={str("idField")} onChange={(e) => set("idField", e.target.value)} />
                  <TextInput label="Username field" value={str("usernameField")} onChange={(e) => set("usernameField", e.target.value)} />
                  <TextInput label="Name field" value={str("nameField")} onChange={(e) => set("nameField", e.target.value)} />
                  <TextInput label="Email field" value={str("emailField")} onChange={(e) => set("emailField", e.target.value)} />
                  <TextInput label="Groups field" value={str("groupsField")} onChange={(e) => set("groupsField", e.target.value)} hint="Empty = no groups." />
                </div>
              </Section>
            </>
          )}

          {type === "ldap" && (
            <>
              <Section
                title="Connection"
                description={
                  <>
                    Apply template:{" "}
                    <button type="button" className="font-medium text-fg underline decoration-line-strong underline-offset-4 hover:decoration-fg" onClick={() => setConfig((c) => ({ ...c, ...ldapPresets.ad }))}>
                      Active Directory
                    </button>{" "}
                    ·{" "}
                    <button type="button" className="font-medium text-fg underline decoration-line-strong underline-offset-4 hover:decoration-fg" onClick={() => setConfig((c) => ({ ...c, ...ldapPresets.openldap }))}>
                      OpenLDAP / FreeIPA
                    </button>
                  </>
                }
              >
                <TextInput
                  label="Server URL"
                  required
                  placeholder="ldaps://dc01.example.com:636"
                  value={str("url")}
                  onChange={(e) => set("url", e.target.value)}
                  hint="ldaps:// (recommended) or ldap:// with StartTLS."
                />
                <Checkbox label="Use StartTLS" description="Only with ldap://." checked={bool("startTls")} onChange={(e) => set("startTls", e.target.checked)} />
                {str("url").startsWith("ldap://") && !bool("startTls") && (
                  <Checkbox
                    label="Allow unencrypted connection"
                    description="Passwords are sent over the network in plain text. For test environments only."
                    checked={bool("allowInsecure")}
                    onChange={(e) => set("allowInsecure", e.target.checked)}
                  />
                )}
                <TextInput
                  label="Service account bind DN"
                  placeholder="CN=svc-camanager,OU=Service,DC=example,DC=com"
                  value={str("bindDn")}
                  onChange={(e) => set("bindDn", e.target.value)}
                  hint="Empty = anonymous search."
                />
                <SecretField label={secretLabel} hasSecret={!!idp?.hasSecret} action={secretAction} onAction={setSecretAction} value={secret} onChange={setSecret} />
              </Section>
              <Section title="User search" description="How a user is found for the name entered. The directory verifies the password via bind.">
                <TextInput label="Base DN" required placeholder="DC=example,DC=com" value={str("userBaseDn")} onChange={(e) => set("userBaseDn", e.target.value)} />
                <TextInput label="Filter" value={str("userFilter")} onChange={(e) => set("userFilter", e.target.value)} hint="{username} is replaced with the name entered." />
                <div className="grid gap-4 sm:grid-cols-2">
                  <TextInput label="Username attribute" value={str("usernameAttr")} onChange={(e) => set("usernameAttr", e.target.value)} />
                  <TextInput label="Unique ID attribute" value={str("idAttr")} onChange={(e) => set("idAttr", e.target.value)} hint="Empty = DN." />
                  <TextInput label="Name attribute" value={str("nameAttr")} onChange={(e) => set("nameAttr", e.target.value)} />
                  <TextInput label="Email attribute" value={str("emailAttr")} onChange={(e) => set("emailAttr", e.target.value)} />
                </div>
              </Section>
              <Section title="Groups" description="Where a user's groups come from.">
                <Segmented
                  label="Group lookup"
                  value={str("groupMode") === "search" ? "search" : "memberof"}
                  onChange={(v) => set("groupMode", v)}
                  items={[
                    ["memberof", "memberOf attribute"],
                    ["search", "Group search"],
                  ]}
                />
                {str("groupMode") !== "search" ? (
                  <>
                    <Checkbox
                      label="Resolve nested groups"
                      description="Active Directory only (LDAP_MATCHING_RULE_IN_CHAIN)."
                      checked={bool("nestedGroups")}
                      onChange={(e) => set("nestedGroups", e.target.checked)}
                    />
                    {bool("nestedGroups") && (
                      <TextInput label="Base DN for groups" value={str("groupBaseDn")} onChange={(e) => set("groupBaseDn", e.target.value)} hint="Empty = base DN of the users." />
                    )}
                  </>
                ) : (
                  <>
                    <TextInput label="Base DN for groups" required value={str("groupBaseDn")} onChange={(e) => set("groupBaseDn", e.target.value)} />
                    <TextInput
                      label="Filter"
                      value={str("groupFilter")}
                      onChange={(e) => set("groupFilter", e.target.value)}
                      placeholder="(&(objectClass=groupOfNames)(member={dn}))"
                      hint="{dn} = DN of the user, {username} = name entered."
                    />
                  </>
                )}
              </Section>
            </>
          )}

          <Section title="TLS" description="For providers with certificates from an internal CA.">
            <TextArea
              label="CA certificate (PEM, optional)"
              rows={4}
              spellCheck={false}
              placeholder="-----BEGIN CERTIFICATE-----"
              value={str("caCertPem")}
              onChange={(e) => set("caCertPem", e.target.value)}
              hint="Added to the system's trusted certificates."
            />
            <Checkbox
              label="Do not verify certificate"
              description="Insecure – for tests only."
              checked={bool("insecureSkipVerify")}
              onChange={(e) => set("insecureSkipVerify", e.target.checked)}
            />
          </Section>

          <Section
            title="Roles"
            description="One group per line, as a name (e.g. ca-admins) or full DN. The role is determined again at every sign-in."
          >
            <TextArea
              label="Administrators"
              rows={3}
              spellCheck={false}
              value={list("adminGroups").join("\n")}
              onChange={(e) => set("adminGroups", linesToList(e.target.value))}
            />
            <TextArea
              label="Viewers"
              rows={3}
              spellCheck={false}
              value={list("viewerGroups").join("\n")}
              onChange={(e) => set("viewerGroups", linesToList(e.target.value))}
            />
            {type === "oidc" && (
              <TextArea
                label="Users"
                rows={3}
                spellCheck={false}
                value={list("userGroups").join("\n")}
                onChange={(e) => set("userGroups", linesToList(e.target.value))}
                hint="Only see “My SSH access” and get their own certificate there."
              />
            )}
            <Select label="Without a matching group" value={str("defaultRole")} onChange={(e) => set("defaultRole", e.target.value)}>
              <option value="">No access</option>
              <option value="viewer">Viewer</option>
              {type === "oidc" && <option value="user">User (own SSH access only)</option>}
            </Select>
          </Section>
        </Card>

        <div className="flex items-center justify-end gap-3">
          {saved && <span className="text-[13px] text-fg-subtle">Saved.</span>}
          <Button type="button" variant="secondary" onClick={() => navigate("/idps")}>
            Cancel
          </Button>
          <Button type="submit" loading={save.isPending}>
            {idp ? "Save" : "Create provider"}
          </Button>
        </div>
      </form>

      <TestCard type={type} idpId={idp?.id} config={config} secret={secretPayload()} />

      {idp && (
        <Card className="mt-6 border-danger-line">
          <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3.5">
            <div>
              <div className="text-sm font-medium text-danger">Delete provider</div>
              <div className="text-[13px] text-fg-subtle">
                Also deletes the {idp.userCount} {idp.userCount === 1 ? "user" : "users"} of this provider and their sessions. The audit log is kept.
              </div>
            </div>
            <Button variant="danger-subtle" onClick={() => setDeleteOpen(true)}>
              Delete
            </Button>
          </div>
        </Card>
      )}

      {idp && (
        <Modal
          open={deleteOpen}
          title="Delete identity provider"
          onClose={() => setDeleteOpen(false)}
          footer={
            <>
              <Button variant="secondary" onClick={() => setDeleteOpen(false)}>
                Cancel
              </Button>
              <Button variant="danger" loading={del.isPending} onClick={() => del.mutate()}>
                Delete permanently
              </Button>
            </>
          }
        >
          <div className="space-y-3 text-sm text-fg-muted">
            {del.isError && <Alert>{errorMessage(del.error)}</Alert>}
            <p>
              “{idp.name}” and {idp.userCount === 1 ? "its user" : `its ${idp.userCount} users`} will be deleted. If they later sign in through
              another provider, new accounts are created.
            </p>
          </div>
        </Modal>
      )}
    </>
  );
}

function SecretField({
  label,
  hasSecret,
  action,
  onAction,
  value,
  onChange,
}: {
  label: string;
  hasSecret: boolean;
  action: "keep" | "set" | "clear";
  onAction: (a: "keep" | "set" | "clear") => void;
  value: string;
  onChange: (v: string) => void;
}) {
  if (hasSecret && action !== "set") {
    return (
      <div className="space-y-1.5">
        <div className="text-[13px] font-medium text-fg">{label}</div>
        <div className="flex flex-wrap items-center gap-2 text-sm text-fg-muted">
          {action === "keep" ? <span>Saved (encrypted).</span> : <span>Will be removed when you save.</span>}
          <Button size="sm" variant="secondary" type="button" onClick={() => onAction("set")}>
            Change
          </Button>
          {action === "keep" ? (
            <Button size="sm" variant="ghost" type="button" onClick={() => onAction("clear")}>
              Remove
            </Button>
          ) : (
            <Button size="sm" variant="ghost" type="button" onClick={() => onAction("keep")}>
              Undo
            </Button>
          )}
        </div>
      </div>
    );
  }
  return (
    <TextInput
      label={label}
      type="password"
      autoComplete="new-password"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      hint={hasSecret ? "Replaces the saved secret." : "Stored encrypted with the master key."}
    />
  );
}

function RedirectURI({ publicUrl, uri }: { publicUrl: string; uri?: string }) {
  if (!publicUrl) {
    return (
      <Alert tone="warning">
        Redirect URI not available: <code className="font-mono text-xs">CA_MANAGER_PUBLIC_URL</code> is not set.
      </Alert>
    );
  }
  return (
    <div className="space-y-1.5">
      <div className="text-[13px] font-medium text-fg">Redirect URI</div>
      {uri ? <CopyValue value={uri} /> : <p className="text-[13px] text-fg-subtle">Assigned when the provider is created; it must be registered with the provider.</p>}
    </div>
  );
}

function TestCard({ type, idpId, config, secret }: { type: IdpType; idpId?: string; config: Config; secret: string | null | undefined }) {
  const [username, setUsername] = useState("");
  const test = useMutation({
    mutationFn: () =>
      api.post<IdpTestResult>("/idps/test", { id: idpId ?? "", type, config, secret: secret ?? undefined, username }),
  });

  let result: ReactNode = null;
  if (test.isError) result = <Alert>{errorMessage(test.error)}</Alert>;
  else if (test.data) {
    const r = test.data;
    result = (
      <div className="space-y-3">
        <Alert tone={r.ok ? "success" : "error"}>{r.message}</Alert>
        {(r.details || r.identity) && (
          <Card>
            <DescList>
              {r.details &&
                Object.entries(r.details)
                  .filter(([, v]) => v)
                  .map(([k, v]) => (
                    <DescItem key={k} label={k}>
                      <span className="font-mono text-xs break-all">{v}</span>
                    </DescItem>
                  ))}
              {r.identity && (
                <>
                  <DescItem label="Username">{r.identity.username}</DescItem>
                  <DescItem label="Unique ID">
                    <span className="font-mono text-xs break-all">{r.identity.externalId}</span>
                  </DescItem>
                  {r.identity.name && <DescItem label="Name">{r.identity.name}</DescItem>}
                  {r.identity.email && <DescItem label="Email">{r.identity.email}</DescItem>}
                  <DescItem label="Groups">
                    {r.identity.groups.length === 0 ? (
                      <span className="text-fg-subtle">none</span>
                    ) : (
                      <ul className="space-y-0.5">
                        {r.identity.groups.map((g) => (
                          <li key={g} className="font-mono text-xs break-all">
                            {g}
                          </li>
                        ))}
                      </ul>
                    )}
                  </DescItem>
                  <DescItem label="Role">
                    {r.role ? <Badge tone={r.role === "admin" ? "indigo" : "gray"}>{roleLabel[r.role]}</Badge> : <Badge tone="red">No access</Badge>}
                  </DescItem>
                </>
              )}
            </DescList>
          </Card>
        )}
      </div>
    );
  }

  return (
    <Card className="mt-6">
      <CardHeader
        title="Test connection"
        description={
          type === "ldap"
            ? "Checks the connection and service account. With a username, the test also shows groups and role (without that user's password)."
            : type === "oidc"
              ? "Fetches the issuer's discovery document. Only an attempt on the sign-in page shows whether sign-in itself works."
              : "Checks the configuration. Only an attempt on the sign-in page shows whether sign-in works."
        }
      />
      <div className="space-y-4 p-4">
        <div className="flex flex-wrap items-end gap-3">
          {type === "ldap" && (
            <div className="w-64">
              <TextInput label="Username (optional)" value={username} onChange={(e) => setUsername(e.target.value)} />
            </div>
          )}
          <Button type="button" variant="secondary" loading={test.isPending} onClick={() => test.mutate()}>
            Run test
          </Button>
        </div>
        {result}
      </div>
    </Card>
  );
}
