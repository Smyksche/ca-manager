// Lean client for the ca-manager REST API.

/** “user” only sees their own SSH access; the role is assigned by an OIDC provider. */
export type Role = "admin" | "viewer" | "user";

export interface User {
  id: number;
  username: string;
  role: Role;
  disabled: boolean;
  createdAt: string;
  updatedAt: string;
  lastLoginAt: string | null;
  displayName: string;
  email: string;
  /** Set for users from an identity provider. */
  source: { id: string; name: string; type: IdpType } | null;
}

export type IdpType = "oidc" | "oauth2" | "ldap";

export const idpTypeLabel: Record<IdpType, string> = {
  oidc: "OpenID Connect",
  oauth2: "OAuth 2.0",
  ldap: "LDAP",
};

export interface IdentityProvider {
  id: string;
  type: IdpType;
  name: string;
  enabled: boolean;
  position: number;
  config: Record<string, unknown>;
  hasSecret: boolean;
  userCount: number;
  redirectUri?: string;
  createdAt: string;
  updatedAt: string;
}

export interface IdpTestResult {
  ok: boolean;
  message: string;
  details?: Record<string, string>;
  identity?: { externalId: string; username: string; name: string; email: string; groups: string[] };
  role?: Role | "";
}

export interface AuditEntry {
  id: number;
  time: string;
  userId: number | null;
  username: string;
  action: string;
  targetType: string;
  targetId: string;
  success: boolean;
  ip: string;
  details?: Record<string, unknown>;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-Requested-With"] = "ca-manager";
  if (body !== undefined) headers["Content-Type"] = "application/json";

  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      credentials: "same-origin",
    });
  } catch {
    throw new ApiError(0, "network", "Server unreachable.");
  }

  if (res.status === 204) return undefined as T;
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    // not JSON
  }
  if (!res.ok) {
    const err = (data as { error?: { code?: string; message?: string } } | null)?.error;
    throw new ApiError(res.status, err?.code ?? `http_${res.status}`, err?.message ?? `Error ${res.status}`);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
  put: <T>(path: string, body: unknown) => request<T>("PUT", path, body),
  del: <T = void>(path: string) => request<T>("DELETE", path),
};

export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return "Unknown error.";
}

const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const dateTimeFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });

export function formatDate(value: string | null | undefined, withSeconds = false): string {
  if (!value) return "–";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "–";
  return (withSeconds ? dateTimeFmt : dateFmt).format(d);
}

export const MIN_PASSWORD_LENGTH = 12;

export const roleLabel: Record<Role, string> = {
  admin: "Administrator",
  viewer: "Viewer",
  user: "User",
};

// ---- Certificate authorities -----------------------------------------------

export type CAState = "stopped" | "starting" | "running" | "stopping" | "crashed" | "failed" | "unreachable";

export interface CAStatus {
  state: CAState;
  pid?: number;
  startedAt?: string;
  healthy: boolean;
  lastError?: string;
  restarts: number;
}

export interface CertInfo {
  subject: string;
  issuer: string;
  serial: string;
  notBefore: string;
  notAfter: string;
  fingerprint: string;
  keyAlgorithm: string;
  signatureAlgorithm: string;
}

export type RootMode = "generate" | "import-root" | "import-intermediate";

export interface CA {
  id: string;
  name: string;
  description: string;
  url: string;
  port: number;
  dnsNames: string[];
  keyType: string;
  rootMode: RootMode;
  rootKeyStored: boolean;
  rootFingerprint: string;
  rootNotAfter: string;
  intermediateNotAfter: string;
  acmeEnabled: boolean;
  autostart: boolean;
  provisionerName: string;
  createdAt: string;
  createdBy: string;
  archivedAt: string | null;
  status: CAStatus;
  configPending: boolean;
  root?: CertInfo;
  intermediate?: CertInfo;
  /** Only for CAs on a remote CA server. */
  node?: { id: string; name: string; online: boolean };
  /** Only while the CA is being moved to another CA server. */
  move?: CAMove;
}

export interface CAMove {
  phase: "copy" | "activate" | "cleanup" | "unknown";
  /** Otherwise the move was interrupted. */
  running: boolean;
  progress?: number | null;
  error: string;
  source?: { id: string; name: string };
  target?: { id: string; name: string };
}

/** A CA server: the local one or a paired remote one. */
export interface CANode {
  id: string;
  name: string;
  local: boolean;
  address: string;
  online: boolean;
  lastError?: string | null;
  version: string;
  hostname: string;
  caCount: number;
  lastSeenAt?: string | null;
  certNotAfter?: string;
  createdAt?: string;
}

export interface CADefaults {
  port: number;
  dnsNames: string[];
  portMin: number;
  portMax: number;
  keyTypes: string[];
}

export const keyTypeLabel: Record<string, string> = {
  "EC-P256": "ECDSA P-256",
  "EC-P384": "ECDSA P-384",
  "RSA-3072": "RSA 3072",
  "RSA-4096": "RSA 4096",
};

export const rootModeLabel: Record<RootMode, string> = {
  generate: "Root generated",
  "import-root": "Root imported",
  "import-intermediate": "Root + intermediate imported",
};

/** Downloads a file via POST (with CSRF header and optional JSON body) and saves it in the browser. */
export async function downloadPost(path: string, fallbackName: string, body?: unknown): Promise<void> {
  const headers: Record<string, string> = { "X-Requested-With": "ca-manager" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`/api${path}`, {
    method: "POST",
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    let msg = `Error ${res.status}`;
    try {
      const data = await res.json();
      msg = data?.error?.message ?? msg;
    } catch {
      // not JSON
    }
    throw new ApiError(res.status, "download_failed", msg);
  }
  const blob = await res.blob();
  const cd = res.headers.get("Content-Disposition") ?? "";
  saveBlob(blob, /filename="([^"]+)"/.exec(cd)?.[1] ?? fallbackName);
}

/** Saves data as a file in the browser. */
export function saveBlob(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function daysUntil(value: string): number {
  return Math.floor((new Date(value).getTime() - Date.now()) / 86_400_000);
}

// ---- CA configuration ------------------------------------------------------

export interface CASettings {
  dnsNames: string[];
  port: number;
  logFormat: "text" | "json";
  tlsMinVersion: "1.2" | "1.3";
  minCertDuration: string;
  defaultCertDuration: string;
  maxCertDuration: string;
  backdate: string;
  disableRenewal: boolean;
  allowRenewalAfterExpiry: boolean;
  crlEnabled: boolean;
  crlGenerateOnRevoke: boolean;
  crlCacheDuration: string;
  crlRenewPeriod: string;
}

export interface ConfigHistoryEntry {
  id: string;
  createdAt: string;
  size: number;
  version: string;
}

export interface CAConfig {
  raw: string;
  version: string;
  settings?: CASettings;
  parseError?: string;
  pendingRestart: boolean;
  history: ConfigHistoryEntry[];
}

export interface ApplyResult {
  changed: boolean;
  restarted: boolean;
  rolledBack: boolean;
  startError?: string;
  version: string;
}

// ---- Provisioners and policy (structure as in linkedca, protojson) --------------------------

export type ProvisionerType = "JWK" | "OIDC" | "ACME" | "X5C" | "SSHPOP";

export interface Durations {
  default?: string;
  min?: string;
  max?: string;
}

export interface LinkedClaims {
  x509?: { enabled?: boolean; durations?: Durations };
  ssh?: { enabled?: boolean; userDurations?: Durations; hostDurations?: Durations };
  disableRenewal?: boolean;
  allowRenewalAfterExpiry?: boolean;
  disableSmallstepExtensions?: boolean;
}

export interface LinkedWebhook {
  id?: string;
  name: string;
  url: string;
  kind: "AUTHORIZING";
  secret?: string;
  bearerToken?: { bearerToken: string };
  basicAuth?: { username: string; password: string };
  disableTlsClientAuth?: boolean;
  certType?: "ALL" | "X509" | "SSH";
}

export interface LinkedProvisioner {
  id?: string;
  type: ProvisionerType;
  name: string;
  details?: {
    JWK?: { publicKey?: string; encryptedPrivateKey?: string };
    ACME?: { forceCn?: boolean; requireEab?: boolean; challenges?: string[] };
    OIDC?: {
      clientId?: string;
      clientSecret?: string;
      configurationEndpoint?: string;
      admins?: string[];
      domains?: string[];
      groups?: string[];
      tenantId?: string;
      listenAddress?: string;
      usernameClaim?: string;
      reservedUsernames?: string[];
    };
    X5C?: { roots?: string[] };
    [k: string]: unknown;
  };
  claims?: LinkedClaims;
  webhooks?: LinkedWebhook[];
  [k: string]: unknown;
}

export interface ProvisionerView {
  provisioner: LinkedProvisioner;
}

export interface X509Names {
  dns?: string[];
  ips?: string[];
  emails?: string[];
  uris?: string[];
  commonNames?: string[];
}

export interface SshNames {
  dns?: string[];
  ips?: string[];
  emails?: string[];
  principals?: string[];
}

export interface LinkedPolicy {
  x509?: { allow?: X509Names; deny?: X509Names; allowWildcardNames?: boolean };
  ssh?: Partial<Record<"user" | "host", { allow?: SshNames; deny?: SshNames }>>;
}

/** base64 → UTF-8 text (protojson encodes bytes as base64). */
export function b64decode(s: string): string {
  try {
    const bin = atob(s);
    return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  } catch {
    return "";
  }
}

/** UTF-8 text → base64. */
export function b64encode(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  bytes.forEach((b) => (bin += String.fromCharCode(b)));
  return btoa(bin);
}

/** Saves text (e.g. PEM) as a file. */
export function downloadText(name: string, text: string, type = "application/x-pem-file"): void {
  saveBlob(new Blob([text], { type }), name);
}

/** PEM → DER (first block). */
export function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const body = pem.replace(/-----(BEGIN|END)[^-]+-----/g, "").replace(/\s+/g, "");
  return Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
}

// ---- Certificates ----------------------------------------------------------

export type CertStatus = "valid" | "expired" | "revoked";

export interface IssuedCert {
  serial: string;
  serialHex: string;
  commonName: string;
  subject: string;
  issuer: string;
  dnsNames?: string[];
  ipAddresses?: string[];
  emailAddresses?: string[];
  uris?: string[];
  notBefore: string;
  notAfter: string;
  keyAlgorithm: string;
  isCA?: boolean;
  provisioner?: { id: string; name: string; type: string };
  revocation?: { revokedAt: string; reasonCode: number; reason?: string; mtls?: boolean; acme?: boolean };
  pem?: string;
  status: CertStatus;
  internal: boolean;
}

export interface CertList {
  items: IssuedCert[];
  total: number;
  counts: Partial<Record<CertStatus | "internal", number>>;
}

export interface IssueResult {
  certificate: IssuedCert;
  certificatePem: string;
  chainPem: string;
  privateKeyPem?: string;
  replacedRevoked: boolean;
  revokeError?: string;
}

export interface CRLInfo {
  available: boolean;
  number?: string;
  thisUpdate?: string;
  nextUpdate?: string;
  entries: { serial: string; revokedAt: string; reasonCode: number }[];
  pem?: string;
  message?: string;
}

export const certStatusLabel: Record<CertStatus, string> = {
  valid: "Valid",
  expired: "Expired",
  revoked: "Revoked",
};

/** Revocation reasons according to RFC 5280. */
export const revocationReasons: [number, string][] = [
  [0, "Unspecified"],
  [1, "Key compromised"],
  [3, "Affiliation changed"],
  [4, "Superseded"],
  [5, "Cessation of operation"],
  [6, "Certificate on hold"],
  [9, "Privilege withdrawn"],
  [2, "CA compromised"],
  [10, "Attribute authority compromised"],
];

export function revocationReasonLabel(code: number): string {
  return revocationReasons.find(([c]) => c === code)?.[1] ?? `Code ${code}`;
}

export const leafKeyTypes: [string, string][] = [
  ["EC-P256", "ECDSA P-256 (recommended)"],
  ["EC-P384", "ECDSA P-384"],
  ["RSA-2048", "RSA 2048"],
  ["RSA-3072", "RSA 3072"],
  ["RSA-4096", "RSA 4096"],
  ["Ed25519", "Ed25519"],
];

// ---- SSH -------------------------------------------------------------------

export type SSHCertType = "user" | "host";

export interface SSHLimits {
  default: string;
  min: string;
  max: string;
}

export interface SSHInfo {
  enabled: boolean;
  userPublicKey?: string;
  hostPublicKey?: string;
  krlPath?: string;
  userLimits: SSHLimits;
  hostLimits: SSHLimits;
}

export interface SSHCert {
  serial: string;
  type: SSHCertType;
  keyId: string;
  principals: string[];
  validAfter: string;
  validBefore: string;
  keyType: string;
  keyFingerprint: string;
  signingKeyType: string;
  signingKeyFingerprint: string;
  /** The person who signed in through an OIDC provisioner. */
  person?: { name: string; email?: string; issuer: string; subject: string };
  criticalOptions?: Record<string, string>;
  extensions?: string[];
  publicKey?: string;
  revocation?: { revokedAt: string; reasonCode: number; reason?: string };
  certificate?: string;
  status: CertStatus;
}

export interface SSHCertList {
  items: SSHCert[];
  total: number;
  counts: Partial<Record<CertStatus | SSHCertType, number>>;
}

export interface SSHIssueResult {
  certificate: SSHCert;
  certificateText: string;
  privateKey?: string;
  encrypted?: boolean;
  publicKey?: string;
}

export const sshCertTypeLabel: Record<SSHCertType, string> = { user: "User", host: "Host" };

export const sshKeyTypes: [string, string][] = [
  ["Ed25519", "Ed25519 (recommended)"],
  ["EC-P256", "ECDSA P-256"],
  ["EC-P384", "ECDSA P-384"],
  ["RSA-3072", "RSA 3072"],
  ["RSA-4096", "RSA 4096"],
];
