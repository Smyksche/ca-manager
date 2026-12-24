//! Messages and data types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Call, Timestamp};

macro_rules! calls {
    ($($ty:ident => $op:literal -> $reply:ty;)*) => {
        $(impl Call for $ty {
            const OP: &'static str = $op;
            type Reply = $reply;
        })*
        /// All operations (for tests and protocol checks).
        pub const OPS: &[&str] = &[$($op),*];
    };
}

calls! {
    NodeInfoReq => "info" -> NodeInfo;
    ControlCsr => "control_csr" -> CsrReply;
    ControlInstall => "control_install" -> ();
    Unpair => "unpair" -> ();
    Defaults => "defaults" -> CaDefaults;
    ListCas => "list" -> Vec<CaView>;
    GetCa => "get" -> CaView;
    CreateCa => "create" -> CreateReply;
    UpdateCa => "update" -> CaView;
    StartCa => "start" -> CaView;
    StopCa => "stop" -> CaView;
    RestartCa => "restart" -> CaView;
    ArchiveCa => "archive" -> CaView;
    RestoreCa => "restore" -> CaView;
    DeleteCa => "delete" -> ();
    GetLogs => "logs" -> Vec<String>;
    GetCaCert => "ca_cert" -> String;
    GetConfig => "config" -> ConfigView;
    GetConfigHistory => "config_history" -> RawConfig;
    ValidateConfig => "config_validate" -> ();
    ApplyConfig => "config_apply" -> ApplyResult;
    ListCerts => "certs" -> CertList;
    GetCert => "cert" -> IssuedCert;
    IssueCert => "issue" -> IssueResult;
    RevokeCert => "revoke" -> ();
    GetCrl => "crl" -> CrlView;
    Backup => "backup" -> BackupReply;
    ListProvisioners => "provisioners" -> Vec<ProvisionerItem>;
    CreateProvisioner => "provisioner_create" -> CreatedProvisioner;
    UpdateProvisioner => "provisioner_update" -> ProvisionerItem;
    DeleteProvisioner => "provisioner_delete" -> ();
    CreateWebhook => "webhook_create" -> Value;
    UpdateWebhook => "webhook_update" -> Value;
    DeleteWebhook => "webhook_delete" -> ();
    GetPolicy => "policy" -> Option<Value>;
    SetPolicy => "policy_set" -> Value;
    DeletePolicy => "policy_delete" -> ();
    GetSsh => "ssh" -> SshInfo;
    EnableSsh => "ssh_enable" -> ApplyResult;
    GetSshFiles => "ssh_files" -> SshFiles;
    ListSshCerts => "ssh_certs" -> SshCertList;
    GetSshCert => "ssh_cert" -> SshCert;
    IssueSshCert => "ssh_issue" -> SshIssueResult;
    RevokeSshCert => "ssh_revoke" -> ();
    RevokeSshPerson => "ssh_revoke_person" -> RevokedCount;
    GetSshOwn => "ssh_own" -> SshOwn;
    IssueSshOwn => "ssh_own_issue" -> SshIssueResult;
    RevokeSshOwn => "ssh_own_revoke" -> ();
    MoveBegin => "move_begin" -> MoveBeginReply;
    MoveLock => "move_lock" -> MoveLockReply;
    MoveExport => "move_export" -> MoveExportReply;
    MoveRead => "move_read" -> MoveData;
    MoveWrite => "move_write" -> ();
    MoveCommit => "move_commit" -> ();
    MoveActivate => "move_activate" -> CaView;
    MoveAbort => "move_abort" -> MoveAbortReply;
    MoveUnlock => "move_unlock" -> CaView;
    MoveFinish => "move_finish" -> ();
}

macro_rules! id_only {
    ($($ty:ident),*) => {
        $(
            #[derive(Debug, Clone, Serialize, Deserialize)]
            pub struct $ty {
                pub id: String,
            }
        )*
    };
}

id_only!(
    GetCa,
    StartCa,
    StopCa,
    RestartCa,
    ArchiveCa,
    RestoreCa,
    DeleteCa,
    GetConfig,
    GetCrl,
    ListProvisioners,
    GetPolicy,
    DeletePolicy,
    GetSsh,
    EnableSsh,
    GetSshFiles
);

// ---- Nodes -------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeInfoReq {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeInfo {
    pub protocol: u32,
    pub version: String,
    pub hostname: String,
}

/// New key and CSR for the control port (renewal, remote nodes only).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlCsr {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CsrReply {
    pub csr: String,
}

/// Installs the certificate issued for the last [`ControlCsr`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlInstall {
    pub certificate: String,
}

/// Removes the pairing; the CAs keep running.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Unpair {}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Defaults {}

/// Suggestions for the creation form.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaDefaults {
    pub port: u16,
    pub dns_names: Vec<String>,
    pub port_min: u16,
    pub port_max: u16,
    pub key_types: Vec<String>,
}

// ---- CAs ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Crashed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaStatus {
    pub state: CaState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub restarts: u32,
}

/// Details of a CA certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    /// Hexadecimal.
    pub serial: String,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    pub fingerprint: String,
    pub key_algorithm: String,
    pub signature_algorithm: String,
}

/// A CA as shown in the web UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub url: String,
    pub port: u16,
    pub dns_names: Vec<String>,
    pub key_type: String,
    pub root_mode: String,
    pub root_key_stored: bool,
    pub root_fingerprint: String,
    pub root_not_after: Timestamp,
    pub intermediate_not_after: Timestamp,
    pub acme_enabled: bool,
    pub autostart: bool,
    pub provisioner_name: String,
    pub created_at: Timestamp,
    pub created_by: String,
    pub archived_at: Option<Timestamp>,
    pub status: CaStatus,
    pub config_pending: bool,
    /// Set while the CA is locked for a move.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moving: Option<MoveRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<CertInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediate: Option<CertInfo>,
}

// ---- Move to another CA server -----------------------------------------------
//
// Sequence: begin (target) → lock, export, read (source) → write, commit
// (target) → activate (target) → finish (source). Until `activate`, both copies
// are locked; before that, abort (target) with unlock (source) cancels the move.
// All steps may be repeated.

/// Size of a transferred chunk in bytes.
pub const MOVE_CHUNK: u64 = 2 << 20;

/// Which copy of a CA being moved this node holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MoveRole {
    /// The original; it is deleted after the move.
    Out,
    /// The new copy; not in operation yet.
    In,
}

/// Checks the target and prepares the takeover.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveBegin {
    pub move_id: String,
    pub id: String,
    pub name: String,
    /// 0 = pick a free port.
    pub port: u16,
    pub dns_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveBeginReply {
    /// Public key the source encrypts the CA keys for.
    pub recipient: String,
    pub port: u16,
    pub dns_names: Vec<String>,
}

/// Stops and locks the original.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveLock {
    pub move_id: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveLockReply {
    /// Was the CA running when it was locked?
    pub was_running: bool,
}

/// Creates the copy to be fetched.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveExport {
    pub move_id: String,
    pub id: String,
    pub recipient: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveExportReply {
    pub size: u64,
    /// SHA-256 of the database copy (hexadecimal).
    pub sha256: String,
    /// CA keys and webhook secrets, readable only by the target.
    pub secrets: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveRead {
    pub move_id: String,
    pub offset: u64,
}

/// A chunk of the database copy (base64), at most [`MOVE_CHUNK`] bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveData {
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveWrite {
    pub move_id: String,
    pub offset: u64,
    pub data: String,
}

/// Checks the data on the target and stores the CA there, locked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveCommit {
    pub move_id: String,
    pub id: String,
    pub size: u64,
    pub sha256: String,
    pub secrets: String,
    pub port: u16,
    pub dns_names: Vec<String>,
}

/// Puts the CA into operation on the target. If the start fails, it stays locked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveActivate {
    pub move_id: String,
    pub id: String,
    pub start: bool,
}

/// Discards the copy on the target as long as it is not in operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveAbort {
    pub move_id: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveAbortReply {
    /// The CA is already in operation on the target; nothing was discarded.
    pub activated: bool,
}

/// Unlocks the original and starts it if it was running before.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveUnlock {
    /// If not given, applies to any move.
    pub move_id: Option<String>,
    pub id: String,
}

/// Deletes the locked original.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveFinish {
    pub move_id: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListCas {
    pub archived: bool,
}

/// User input for a new CA (web UI format).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct CreateInput {
    pub name: String,
    pub description: String,
    pub organization: String,
    pub country: String,
    pub dns_names: Vec<String>,
    /// 0 = automatic.
    pub port: u32,
    pub key_type: String,
    pub root_validity_days: i64,
    pub intermediate_validity_days: i64,
    pub default_cert_hours: i64,
    pub max_cert_hours: i64,
    pub root_mode: String,
    pub root_cert_pem: String,
    pub root_key_pem: String,
    pub root_key_password: String,
    pub intermediate_cert_pem: String,
    pub intermediate_key_pem: String,
    pub intermediate_key_password: String,
    pub acme: bool,
    pub ssh: bool,
    pub autostart: bool,
    pub start_now: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCa {
    pub id: String,
    pub created_by: String,
    pub input: CreateInput,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateReply {
    pub ca: CaView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateCa {
    pub id: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub autostart: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetLogs {
    pub id: String,
    pub lines: usize,
}

/// `root`, `intermediate` or `chain` (intermediate + root) as PEM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetCaCert {
    pub id: String,
    pub which: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Backup {
    pub id: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupReply {
    /// ZIP archive, base64-encoded.
    pub zip: String,
}

// ---- Configuration -----------------------------------------------------------

/// Form values of the CA configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Settings {
    pub dns_names: Vec<String>,
    pub port: u32,
    pub log_format: String,
    pub tls_min_version: String,
    pub min_cert_duration: String,
    pub default_cert_duration: String,
    pub max_cert_duration: String,
    pub backdate: String,
    pub disable_renewal: bool,
    pub allow_renewal_after_expiry: bool,
    pub crl_enabled: bool,
    pub crl_generate_on_revoke: bool,
    pub crl_cache_duration: String,
    pub crl_renew_period: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub id: String,
    pub created_at: Timestamp,
    pub size: usize,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigView {
    pub raw: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
    pub pending_restart: bool,
    pub history: Vec<HistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetConfigHistory {
    pub id: String,
    pub hid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawConfig {
    pub raw: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidateConfig {
    pub id: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConfigChange {
    Settings(Settings),
    Raw(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyConfig {
    pub id: String,
    /// Version the change is based on (optimistic locking).
    pub version: String,
    pub change: ConfigChange,
    pub restart: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyResult {
    pub changed: bool,
    pub restarted: bool,
    pub rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_error: Option<String>,
    pub version: String,
}

// ---- Certificates ------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertStatus {
    Valid,
    Expired,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisionerRef {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Revocation {
    pub revoked_at: Timestamp,
    pub reason_code: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// The revocation came in over ACME.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acme: bool,
}

/// An issued certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedCert {
    pub serial: String,
    pub serial_hex: String,
    pub common_name: String,
    pub subject: String,
    pub issuer: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    pub key_algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioner: Option<ProvisionerRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<Revocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    pub status: CertStatus,
    pub internal: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListCerts {
    pub id: String,
    pub query: String,
    /// Empty, `valid`, `expired` or `revoked`.
    pub status: Option<CertStatus>,
    pub offset: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertList {
    pub items: Vec<IssuedCert>,
    pub total: usize,
    pub counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetCert {
    pub id: String,
    pub serial: String,
}

/// Issuance via the web UI. Without a CSR the node generates the key.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct IssueInput {
    pub csr: String,
    pub common_name: String,
    pub sans: Vec<String>,
    pub key_type: String,
    pub key_password: String,
    /// Go duration, e.g. `720h`; empty = the CA's default.
    pub validity: String,
    /// Serial number of the replaced certificate.
    pub replaces: String,
    pub revoke_replaced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueCert {
    pub id: String,
    pub input: IssueInput,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueResult {
    pub certificate: IssuedCert,
    pub certificate_pem: String,
    pub chain_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_pem: Option<String>,
    pub replaced_revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeCert {
    pub id: String,
    pub serial: String,
    pub reason_code: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrlEntryView {
    pub serial: String,
    pub revoked_at: Timestamp,
    pub reason_code: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrlView {
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub this_update: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_update: Option<Timestamp>,
    pub entries: Vec<CrlEntryView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

// ---- SSH ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SshCertType {
    User,
    Host,
}

/// Lifetimes for issuance in the web UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshLimits {
    pub min: String,
    pub default: String,
    pub max: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshInfo {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_public_key: String,
    /// Path of the revocation list; filled in by the manager.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub krl_path: Option<String>,
    pub user_limits: SshLimits,
    pub host_limits: SshLimits,
}

/// Files that can be fetched without signing in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshFiles {
    pub user_ca: String,
    pub host_ca: String,
    /// Revocation list (KRL), base64.
    pub krl: String,
}

/// Person who authenticated via an OIDC provisioner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshPerson {
    /// Username at the identity provider, otherwise the email address.
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub email: String,
    pub issuer: String,
    pub subject: String,
}

/// An SSH certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshCert {
    pub serial: String,
    #[serde(rename = "type")]
    pub kind: SshCertType,
    pub key_id: String,
    pub principals: Vec<String>,
    pub valid_after: Timestamp,
    pub valid_before: Timestamp,
    pub key_type: String,
    pub key_fingerprint: String,
    pub signing_key_type: String,
    pub signing_key_fingerprint: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub critical_options: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<Revocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<SshPerson>,
    /// Content of the `*-cert.pub` file; only in the detail view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// Public key in OpenSSH format; only in the detail view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    pub status: CertStatus,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListSshCerts {
    pub id: String,
    pub query: String,
    pub status: Option<CertStatus>,
    #[serde(rename = "type")]
    pub kind: Option<SshCertType>,
    pub offset: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshCertList {
    pub items: Vec<SshCert>,
    pub total: usize,
    pub counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetSshCert {
    pub id: String,
    pub serial: String,
}

/// Issuance via the web UI. Without a public key the node generates a key
/// pair.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SshIssueInput {
    /// `user` or `host`.
    #[serde(rename = "type")]
    pub kind: String,
    pub key_id: String,
    pub principals: Vec<String>,
    pub public_key: String,
    pub key_type: String,
    pub passphrase: String,
    pub validity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueSshCert {
    pub id: String,
    pub input: SshIssueInput,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshIssueResult {
    pub certificate: SshCert,
    pub certificate_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeSshCert {
    pub id: String,
    pub serial: String,
    pub reason_code: i64,
    pub reason: String,
}

/// Revokes all valid certificates of the person who owns the certificate `serial`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeSshPerson {
    pub id: String,
    pub serial: String,
    pub reason_code: i64,
    pub reason: String,
}

/// Own SSH access of the person signed in to CA Manager. `claims` are the
/// verified claims of their ID token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetSshOwn {
    pub id: String,
    pub claims: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshOwn {
    /// Provisioners through which they can get a certificate.
    pub options: Vec<SshOwnOption>,
    pub certificates: Vec<SshCert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshOwnOption {
    pub provisioner: String,
    pub principals: Vec<String>,
    pub lifetime: String,
    /// Why there is none after all, for example because of a blocked name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Without a public key the node generates a key pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueSshOwn {
    pub id: String,
    pub claims: Value,
    pub provisioner: String,
    pub public_key: String,
    pub passphrase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeSshOwn {
    pub id: String,
    pub claims: Value,
    pub serial: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedCount {
    pub count: usize,
}

// ---- Provisioners, webhooks, policy ------------------------------------------
//
// Structure and validation of the JSON objects are up to the node.

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionerItem {
    pub provisioner: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateProvisioner {
    pub id: String,
    pub provisioner: Value,
    /// Password for the JWK key; empty = generate one.
    #[serde(default)]
    pub jwk_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedProvisioner {
    pub provisioner: ProvisionerItem,
    /// Generated password; not stored anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwk_password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProvisioner {
    pub id: String,
    pub name: String,
    pub provisioner: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteProvisioner {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWebhook {
    pub id: String,
    pub provisioner: String,
    pub webhook: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateWebhook {
    pub id: String,
    pub provisioner: String,
    pub name: String,
    pub webhook: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteWebhook {
    pub id: String,
    pub provisioner: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetPolicy {
    pub id: String,
    pub policy: Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip<C: Call + std::fmt::Debug>(msg: C) {
        let v = serde_json::to_value(&msg).expect("encode");
        let back: C = serde_json::from_value(v.clone()).expect("decode");
        assert_eq!(serde_json::to_value(&back).expect("encode"), v, "{}", C::OP);
    }

    #[test]
    fn messages_roundtrip() {
        let id = || "ca-abcdefgh".to_string();
        roundtrip(NodeInfoReq {});
        roundtrip(Defaults {});
        roundtrip(ListCas { archived: true });
        roundtrip(GetCa { id: id() });
        roundtrip(CreateCa {
            id: id(),
            created_by: "admin".into(),
            input: CreateInput {
                name: "Test".into(),
                dns_names: vec!["localhost".into()],
                ..Default::default()
            },
        });
        roundtrip(UpdateCa {
            id: id(),
            name: Some("X".into()),
            ..Default::default()
        });
        roundtrip(GetLogs {
            id: id(),
            lines: 10,
        });
        roundtrip(GetCaCert {
            id: id(),
            which: "chain".into(),
        });
        roundtrip(GetConfigHistory {
            id: id(),
            hid: "20260101T000000.000Z".into(),
        });
        roundtrip(ApplyConfig {
            id: id(),
            version: "abc".into(),
            change: ConfigChange::Settings(Settings::default()),
            restart: true,
        });
        roundtrip(ApplyConfig {
            id: id(),
            version: "abc".into(),
            change: ConfigChange::Raw("{}".into()),
            restart: false,
        });
        roundtrip(ListCerts {
            id: id(),
            status: Some(CertStatus::Revoked),
            limit: 50,
            ..Default::default()
        });
        roundtrip(IssueCert {
            id: id(),
            input: IssueInput {
                common_name: "a".into(),
                ..Default::default()
            },
        });
        roundtrip(RevokeCert {
            id: id(),
            serial: "1".into(),
            reason_code: 1,
            reason: String::new(),
        });
        roundtrip(Backup {
            id: id(),
            password: "x".into(),
        });
        let mut ops = OPS.to_vec();
        ops.sort_unstable();
        ops.dedup();
        assert_eq!(ops.len(), OPS.len(), "operation names must be unique");
    }

    #[test]
    fn view_json_matches_web_ui() {
        let view = CaView {
            id: "ca-x".into(),
            name: "N".into(),
            description: String::new(),
            url: "https://localhost:9000".into(),
            port: 9000,
            dns_names: vec!["localhost".into()],
            key_type: "EC-P256".into(),
            root_mode: "generate".into(),
            root_key_stored: true,
            root_fingerprint: "ab".into(),
            root_not_after: Timestamp(0),
            intermediate_not_after: Timestamp(0),
            acme_enabled: false,
            autostart: true,
            provisioner_name: String::new(),
            created_at: Timestamp(0),
            created_by: "admin".into(),
            archived_at: None,
            status: CaStatus {
                state: CaState::Running,
                started_at: None,
                healthy: true,
                last_error: None,
                restarts: 0,
            },
            config_pending: false,
            moving: None,
            root: None,
            intermediate: None,
        };
        let v = serde_json::to_value(&view).expect("json");
        assert_eq!(v["dnsNames"][0], "localhost");
        assert_eq!(v["archivedAt"], serde_json::Value::Null);
        assert_eq!(v["status"]["state"], "running");
        assert_eq!(v["rootNotAfter"], "1970-01-01T00:00:00Z");
        assert!(v.get("root").is_none());
    }
}
