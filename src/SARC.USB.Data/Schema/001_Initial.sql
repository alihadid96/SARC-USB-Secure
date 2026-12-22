-- SARC USB Secure — central database, schema version 1 (SQLite, ADR-0007).
-- Port of the section 13 design. Applied automatically by the server on first start.
-- Conventions: timestamps are UTC ISO-8601 text ('…Z'); GUIDs are lower-case text; booleans are 0/1;
-- no column ever holds a plaintext key (wrapped keys only).

CREATE TABLE Roles (
    RoleId          INTEGER PRIMARY KEY,
    Name            TEXT NOT NULL UNIQUE,
    AdGroupObjectId TEXT NULL,
    Description     TEXT NULL
);
CREATE UNIQUE INDEX UX_Roles_AdGroup ON Roles(AdGroupObjectId) WHERE AdGroupObjectId IS NOT NULL;

CREATE TABLE Permissions (
    PermissionId INTEGER PRIMARY KEY,
    Code         TEXT NOT NULL UNIQUE
);

CREATE TABLE RolePermissions (
    RoleId       INTEGER NOT NULL REFERENCES Roles(RoleId),
    PermissionId INTEGER NOT NULL REFERENCES Permissions(PermissionId),
    PRIMARY KEY (RoleId, PermissionId)
);

CREATE TABLE Administrators (
    AdministratorId INTEGER PRIMARY KEY,
    AdUserObjectId  TEXT NOT NULL UNIQUE,
    DisplayName     TEXT NOT NULL,
    RoleId          INTEGER NOT NULL REFERENCES Roles(RoleId),
    IsActive        INTEGER NOT NULL DEFAULT 1 CHECK (IsActive IN (0,1)),
    CreatedUtc      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    DeletedUtc      TEXT NULL
);

CREATE TABLE AuthorizedComputers (
    ComputerId         INTEGER PRIMARY KEY,
    AdComputerObjectId TEXT NOT NULL UNIQUE,
    DnsName            TEXT NOT NULL,                 -- display only, never used for decisions
    Status             TEXT NOT NULL CHECK (Status IN ('Pending','Active','Revoked')),
    TrustLevel         TEXT NOT NULL CHECK (TrustLevel IN ('Strict','Compatibility','Untrusted')),
    CompatibilityApprovedUntilUtc TEXT NULL,
    CompatibilityExceptionRef     TEXT NULL,
    CreatedUtc         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    RevokedUtc         TEXT NULL,
    DeletedUtc         TEXT NULL,
    CHECK (TrustLevel <> 'Compatibility' OR (CompatibilityApprovedUntilUtc IS NOT NULL AND CompatibilityExceptionRef IS NOT NULL))
);

CREATE TABLE MachineCertificates (
    CertificateId    INTEGER PRIMARY KEY,
    ComputerId       INTEGER NOT NULL REFERENCES AuthorizedComputers(ComputerId),
    Purpose          TEXT NOT NULL CHECK (Purpose IN ('MachineAuth','KeyRelease')),
    ThumbprintSha256 TEXT NOT NULL UNIQUE CHECK (length(ThumbprintSha256) = 64),
    IssuerDn         TEXT NOT NULL,
    SerialNumber     TEXT NOT NULL,
    NotBeforeUtc     TEXT NOT NULL,
    NotAfterUtc      TEXT NOT NULL,
    TpmAttested      INTEGER NOT NULL CHECK (TpmAttested IN (0,1)),
    PublicKey        BLOB NOT NULL,                   -- SubjectPublicKeyInfo (public)
    Status           TEXT NOT NULL CHECK (Status IN ('Active','Superseded','Revoked')),
    CreatedUtc       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CHECK (NotAfterUtc > NotBeforeUtc)
);
CREATE INDEX IX_Cert_Computer ON MachineCertificates(ComputerId, Purpose, Status);

CREATE TABLE EncryptionKeys (                          -- KEK versions: metadata only; the KEK lives in the Windows key store
    KekVersionId INTEGER PRIMARY KEY,
    KeyStoreRef  TEXT NOT NULL,                        -- CNG key name, not key material
    Algorithm    TEXT NOT NULL,
    Status       TEXT NOT NULL CHECK (Status IN ('Active','DecryptOnly','Retired')),
    CreatedUtc   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    RetiredUtc   TEXT NULL
);
CREATE UNIQUE INDEX UX_Kek_OneActive ON EncryptionKeys(Status) WHERE Status = 'Active';

CREATE TABLE USBDevices (
    DeviceId              TEXT PRIMARY KEY,           -- server-issued, written to the USB header
    OwnerAdUserObjectId   TEXT NULL,
    Label                 TEXT NULL,
    HardwareSerialHint    TEXT NULL,                  -- informational only, NOT identity (section 26)
    FormatVersion         INTEGER NOT NULL,
    AlgorithmSuite        INTEGER NOT NULL,
    Status                TEXT NOT NULL CHECK (Status IN ('Initializing','Active','Suspended','Revoked','Retired')),
    CurrentKeyVersion     INTEGER NOT NULL CHECK (CurrentKeyVersion >= 1),
    CommittedGeneration   INTEGER NOT NULL DEFAULT 0 CHECK (CommittedGeneration >= 0),
    PendingGeneration     INTEGER NULL,
    MaxConcurrentSessions INTEGER NOT NULL DEFAULT 1 CHECK (MaxConcurrentSessions BETWEEN 1 AND 10),
    CreatedUtc            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    InitializedUtc        TEXT NULL,
    RevokedUtc            TEXT NULL,
    DeletedUtc            TEXT NULL,
    CHECK (Status <> 'Active' OR InitializedUtc IS NOT NULL),
    CHECK (PendingGeneration IS NULL OR PendingGeneration = CommittedGeneration + 1)
);
CREATE INDEX IX_Usb_Owner ON USBDevices(OwnerAdUserObjectId);

CREATE TABLE KeyVersions (                              -- wrapped DEKs, one row per device key version
    DeviceId     TEXT NOT NULL REFERENCES USBDevices(DeviceId),
    KeyVersion   INTEGER NOT NULL,
    KekVersionId INTEGER NOT NULL REFERENCES EncryptionKeys(KekVersionId),
    WrappedDek   BLOB NOT NULL,                         -- never plaintext
    Status       TEXT NOT NULL CHECK (Status IN ('Pending','Active','Superseded','Revoked','Destroyed')),
    CreatedUtc   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    DestroyedUtc TEXT NULL,
    PRIMARY KEY (DeviceId, KeyVersion),
    CHECK (Status <> 'Destroyed' OR DestroyedUtc IS NOT NULL)
);
CREATE UNIQUE INDEX UX_Kv_OneActive ON KeyVersions(DeviceId) WHERE Status = 'Active';

CREATE TABLE SecurityPolicies (
    RuleId          TEXT PRIMARY KEY,
    Effect          TEXT NOT NULL CHECK (Effect IN ('Allow','Deny')),
    SubjectKind     TEXT NOT NULL CHECK (SubjectKind IN ('User','Computer','Group','Department')),
    SubjectObjectId TEXT NOT NULL,
    DeviceScope     TEXT NOT NULL CHECK (DeviceScope IN ('SpecificDevice','OwnedByRequestingUser','AnyRegisteredDevice')),
    DeviceId        TEXT NULL REFERENCES USBDevices(DeviceId),
    Rights          INTEGER NOT NULL CHECK (Rights IN (1,2,3)),
    ValidFromUtc    TEXT NULL,
    ValidUntilUtc   TEXT NULL,
    Enabled         INTEGER NOT NULL DEFAULT 1 CHECK (Enabled IN (0,1)),
    CreatedByAdministratorId INTEGER NOT NULL REFERENCES Administrators(AdministratorId),
    CreatedUtc      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    DeletedUtc      TEXT NULL,
    CHECK ((DeviceScope = 'SpecificDevice' AND DeviceId IS NOT NULL) OR (DeviceScope <> 'SpecificDevice' AND DeviceId IS NULL)),
    CHECK (NOT (Effect = 'Allow' AND Rights = 2)),
    CHECK (ValidUntilUtc IS NULL OR ValidFromUtc IS NULL OR ValidUntilUtc > ValidFromUtc)
);
CREATE INDEX IX_Pol_Subject ON SecurityPolicies(SubjectKind, SubjectObjectId) WHERE DeletedUtc IS NULL;

CREATE TABLE USBAccessSessions (
    SessionId        TEXT PRIMARY KEY,
    DeviceId         TEXT NOT NULL REFERENCES USBDevices(DeviceId),
    ComputerId       INTEGER NOT NULL REFERENCES AuthorizedComputers(ComputerId),
    AdUserObjectId   TEXT NOT NULL,
    Rights           INTEGER NOT NULL CHECK (Rights IN (1,3)),
    Status           TEXT NOT NULL CHECK (Status IN ('Active','Terminated')),
    StartedUtc       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    LastHeartbeatUtc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    EndedUtc         TEXT NULL,
    EndReason        TEXT NULL
);
CREATE INDEX IX_Sess_ActiveByDevice ON USBAccessSessions(DeviceId) WHERE Status = 'Active';

-- Replay protection state (ADR-0003). Persisted so a server restart forgets nothing (THREAT 26).
CREATE TABLE LeaseSequences (
    SessionId           TEXT PRIMARY KEY,
    LastRequestSequence INTEGER NOT NULL CHECK (LastRequestSequence >= 0),
    LastLeaseSequence   INTEGER NOT NULL DEFAULT 0 CHECK (LastLeaseSequence >= 0)
);

CREATE TABLE SeenNonces (
    Nonce        BLOB PRIMARY KEY CHECK (length(Nonce) = 32),
    SeenUtcTicks INTEGER NOT NULL
);
CREATE INDEX IX_Nonce_Seen ON SeenNonces(SeenUtcTicks);

-- Recovery: the two-person rule is enforced by the database itself (sections 10, 32).
CREATE TABLE RecoveryRequests (
    RecoveryRequestId INTEGER PRIMARY KEY,
    DeviceId          TEXT NOT NULL REFERENCES USBDevices(DeviceId),
    Operation         TEXT NOT NULL CHECK (Operation IN ('ReleaseToRecoveryWorkstation','ReinitializeKeepData','Destroy')),
    RecoveryWorkstationComputerId INTEGER NOT NULL REFERENCES AuthorizedComputers(ComputerId),
    RequestedByAdministratorId INTEGER NOT NULL REFERENCES Administrators(AdministratorId),
    Reason            TEXT NOT NULL,
    Status            TEXT NOT NULL CHECK (Status IN ('Pending','Approved','Used','Expired','Rejected')),
    CreatedUtc        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    ExpiresUtc        TEXT NOT NULL,
    UsedUtc           TEXT NULL,
    UNIQUE (RecoveryRequestId, RequestedByAdministratorId),
    CHECK (ExpiresUtc > CreatedUtc),
    CHECK ((Status = 'Used' AND UsedUtc IS NOT NULL) OR (Status <> 'Used' AND UsedUtc IS NULL))
);

CREATE TABLE RecoveryApprovals (
    RecoveryRequestId          INTEGER NOT NULL,
    RequestedByAdministratorId INTEGER NOT NULL,
    ApproverAdministratorId    INTEGER NOT NULL REFERENCES Administrators(AdministratorId),
    Decision                   TEXT NOT NULL CHECK (Decision IN ('Approve','Reject')),
    DecidedUtc                 TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (RecoveryRequestId, ApproverAdministratorId),
    FOREIGN KEY (RecoveryRequestId, RequestedByAdministratorId) REFERENCES RecoveryRequests(RecoveryRequestId, RequestedByAdministratorId),
    CHECK (ApproverAdministratorId <> RequestedByAdministratorId)
);

CREATE TABLE AccessLogs (
    AccessLogId        INTEGER PRIMARY KEY,
    OccurredUtc        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CorrelationId      TEXT NOT NULL,
    Operation          TEXT NOT NULL,
    DeviceId           TEXT NULL,
    AdComputerObjectId TEXT NULL,
    AdUserObjectId     TEXT NULL,
    Decision           TEXT NULL CHECK (Decision IN ('Allow','Deny')),
    FailureReason      TEXT NULL
);
CREATE INDEX IX_Log_Time ON AccessLogs(OccurredUtc);
CREATE INDEX IX_Log_Device ON AccessLogs(DeviceId, OccurredUtc);

CREATE TABLE AuditEvents (                               -- tamper-evident: each row hashes the previous one
    AuditEventId    INTEGER PRIMARY KEY,
    OccurredUtc     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CorrelationId   TEXT NOT NULL,
    ActorAdObjectId TEXT NULL,
    Action          TEXT NOT NULL,
    TargetType      TEXT NULL,
    TargetId        TEXT NULL,
    DetailsJson     TEXT NULL,
    PreviousHash    BLOB NULL,
    EntryHash       BLOB NOT NULL CHECK (length(EntryHash) = 32)
);
CREATE TRIGGER TR_AuditEvents_NoUpdate BEFORE UPDATE ON AuditEvents
BEGIN SELECT RAISE(ABORT, 'AuditEvents is append-only'); END;
CREATE TRIGGER TR_AuditEvents_NoDelete BEFORE DELETE ON AuditEvents
BEGIN SELECT RAISE(ABORT, 'AuditEvents is append-only'); END;

CREATE TABLE SystemConfiguration (
    ConfigKey   TEXT PRIMARY KEY,
    ConfigValue TEXT NOT NULL,                           -- never secrets
    UpdatedByAdministratorId INTEGER NULL REFERENCES Administrators(AdministratorId),
    UpdatedUtc  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
