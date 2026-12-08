//! SQLite-backed local storage through the host's shared SQLite ABI.
//!
//! Dactyl owns the narrow driver boundary: route selection, parameter
//! binding, atomic batches, access mode, row/result normalization, and stable
//! error categories. SQLite owns file compatibility, SQL execution, locking,
//! journaling, and constraint enforcement. No SQLite Rust wrapper, bundled
//! amalgamation, or `libsqlite3-sys` dependency is used.

mod ffi;
mod inspection;
mod receipts;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod recovery;

use std::collections::BTreeMap;
use std::ffi::{c_int, c_void, CString};
use std::fs::{self, File, OpenOptions as FsOpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::action_receipt::{
    ActionReceiptAppendOutcome, ActionReceiptAppendRequest, ActionReceiptPage,
    ActionReceiptReconciliation, ReceiptCursor,
};
use crate::adapter::Adapter;
use crate::budget::{
    mark_local_rollback, mark_remote_uncertain, preflight_batch, preflight_statement,
    DecodedResultTracker, ResourceBudget,
};
use crate::contract::{
    AccessMode, AtomicResult, BackupResult, GeneratedKey, IntegrityReport, OpenOptions, Operation,
    OperationKind, OperationResult, RecoveryJournalMode, RecoveryOptions, RecoveryResult,
    WriteResult,
};
use crate::error::{AdapterErrorKind, DactylError};
use crate::inspection::ScanOutcome;
use crate::rows::{Parameter, Row, Rows};
use crate::schema::{
    ColumnSchema, ForeignKeyAction, ForeignKeySchema, IndexSchema, StoreSchema, TableSchema,
};

const SCHEMA_DESCRIPTION_VERSION: u32 = 1;

pub struct SqliteAdapter {
    connection: Mutex<SqliteConnection>,
    options: OpenOptions,
    budget: ResourceBudget,
    path: String,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    file_identity: Option<(u64, u64)>,
}

struct SqliteConnection {
    api: Arc<ffi::Api>,
    database: *mut ffi::sqlite3,
    path: String,
}

// SQLite serializes access according to the flags supplied at open time. The
// adapter additionally holds the connection behind a Mutex, so the raw handle
// is never concurrently used by safe Dactyl code.
unsafe impl Send for SqliteConnection {}
unsafe impl Sync for SqliteConnection {}

static OPEN_CONNECTIONS: OnceLock<Mutex<BTreeMap<PathBuf, usize>>> = OnceLock::new();

fn open_connections() -> &'static Mutex<BTreeMap<PathBuf, usize>> {
    OPEN_CONNECTIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn path_key(path: &str) -> Option<PathBuf> {
    (path != ":memory:").then(|| {
        fs::canonicalize(path).unwrap_or_else(|_| {
            let path = PathBuf::from(path);
            if path.is_absolute() {
                path
            } else {
                std::env::current_dir()
                    .map(|directory| directory.join(&path))
                    .unwrap_or(path)
            }
        })
    })
}

fn register_connection(path: &str) -> Result<(), DactylError> {
    let Some(path) = path_key(path) else {
        return Ok(());
    };
    let mut connections = open_connections().lock().map_err(|_| {
        DactylError::adapter(
            AdapterErrorKind::Storage,
            "SQLite connection registry lock poisoned",
        )
    })?;
    *connections.entry(path).or_default() += 1;
    Ok(())
}

fn unregister_connection(path: &str) {
    let Some(path) = path_key(path) else {
        return;
    };
    if let Ok(mut connections) = open_connections().lock() {
        if let Some(count) = connections.get_mut(&path) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                connections.remove(&path);
            }
        }
    }
}

fn has_other_connection(path: &str) -> Result<bool, DactylError> {
    let Some(path) = path_key(path) else {
        return Ok(false);
    };
    let connections = open_connections().lock().map_err(|_| {
        DactylError::adapter(
            AdapterErrorKind::Storage,
            "SQLite connection registry lock poisoned",
        )
    })?;
    Ok(connections.get(&path).copied().unwrap_or_default() > 1)
}

impl Drop for SqliteConnection {
    fn drop(&mut self) {
        if !self.database.is_null() {
            unsafe {
                let _ = self.api.close(self.database);
            }
        }
    }
}

impl SqliteConnection {
    fn close(&mut self) -> Result<(), DactylError> {
        if self.database.is_null() {
            return Ok(());
        }
        let code = unsafe { self.api.close(self.database) };
        if code == ffi::SQLITE_OK {
            self.database = std::ptr::null_mut();
            Ok(())
        } else {
            Err(self.error("close SQLite database", code))
        }
    }
}

impl SqliteAdapter {
    #[allow(dead_code)]
    pub fn open_with_options(path: &str, options: OpenOptions) -> Result<Self, DactylError> {
        Self::open_with_options_and_budget(path, options, ResourceBudget::default())
    }

    pub fn open_with_options_and_budget(
        path: &str,
        options: OpenOptions,
        budget: ResourceBudget,
    ) -> Result<Self, DactylError> {
        budget.validate()?;
        if path != ":memory:" {
            let path_ref = Path::new(path);
            if options.access_mode == AccessMode::ReadOnly && !path_ref.exists() {
                return Err(DactylError::adapter_with_code(
                    AdapterErrorKind::NotFound,
                    "missing_database",
                    format!("SQLite database does not exist: {path}"),
                ));
            }
            if options.access_mode == AccessMode::ReadWrite {
                if let Some(parent) = path_ref
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                {
                    fs::create_dir_all(parent).map_err(|error| {
                        DactylError::adapter_with_code(
                            AdapterErrorKind::Storage,
                            "create_parent_failed",
                            format!("create SQLite parent directory: {error}"),
                        )
                    })?;
                }
            }
            if options.access_mode != AccessMode::ReadWrite || path_ref.exists() {
                validate_existing_sqlite_header(path_ref)?;
            }
        }

        let api = Arc::new(ffi::Api::load()?);
        let database = open_database(&api, path, options.access_mode)?;
        let connection = SqliteConnection {
            api,
            database,
            path: path.to_string(),
        };
        let result = configure_connection(&connection, options);
        if let Err(error) = result {
            drop(connection);
            return Err(error);
        }

        register_connection(path)?;
        Ok(Self {
            connection: Mutex::new(connection),
            options,
            budget,
            path: path.to_string(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            file_identity: file_identity(path),
        })
    }

    fn connection(&self) -> Result<MutexGuard<'_, SqliteConnection>, DactylError> {
        self.connection.lock().map_err(|_| {
            DactylError::adapter(AdapterErrorKind::Storage, "SQLite connection lock poisoned")
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn file_identity(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

impl Drop for SqliteAdapter {
    fn drop(&mut self) {
        unregister_connection(&self.path);
    }
}

fn open_database(
    api: &Arc<ffi::Api>,
    path: &str,
    access_mode: AccessMode,
) -> Result<*mut ffi::sqlite3, DactylError> {
    let filename = CString::new(path).map_err(|_| {
        DactylError::adapter_with_code(
            AdapterErrorKind::InvalidOperation,
            "invalid_path",
            "SQLite path contains an interior NUL byte",
        )
    })?;
    let flags = match access_mode {
        AccessMode::ReadWrite => ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE,
        AccessMode::ReadOnly => ffi::SQLITE_OPEN_READONLY,
    } | ffi::SQLITE_OPEN_FULLMUTEX;
    let mut database = std::ptr::null_mut();
    let code = unsafe { api.open_v2(filename.as_ptr(), &mut database, flags) };
    if code != ffi::SQLITE_OK {
        let error = if database.is_null() {
            DactylError::adapter_with_code(
                AdapterErrorKind::Unavailable,
                "cannot_open",
                format!("open SQLite database {path}: SQLite error code {code}"),
            )
        } else {
            let failure = unsafe { api.failure(database) };
            map_sqlite_failure("open SQLite database", failure)
        };
        if !database.is_null() {
            unsafe {
                let _ = api.close(database);
            }
        }
        return Err(error);
    }
    if database.is_null() {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Unavailable,
            "cannot_open",
            format!("open SQLite database {path}: SQLite returned no handle"),
        ));
    }
    Ok(database)
}

fn configure_connection(
    connection: &SqliteConnection,
    options: OpenOptions,
) -> Result<(), DactylError> {
    let timeout = options
        .lock_timeout
        .as_millis()
        .try_into()
        .unwrap_or(c_int::MAX);
    let code = unsafe { connection.api.busy_timeout(connection.database, timeout) };
    if code != ffi::SQLITE_OK {
        return Err(connection.error("configure SQLite busy timeout", code));
    }
    exec_sql(connection, "PRAGMA foreign_keys = ON")
        .map_err(|error| connection.error_from_failure("enable SQLite foreign keys", error))
}

fn validate_existing_sqlite_header(path: &Path) -> Result<(), DactylError> {
    let metadata = fs::metadata(path).map_err(|error| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Storage,
            "stat_database_failed",
            format!("inspect SQLite database: {error}"),
        )
    })?;
    if metadata.len() == 0 {
        return Ok(());
    }

    let mut file = fs::File::open(path).map_err(|error| {
        DactylError::adapter_with_code(
            AdapterErrorKind::Storage,
            "read_database_header_failed",
            format!("read SQLite database header: {error}"),
        )
    })?;
    let mut header = [0_u8; 16];
    if file.read_exact(&mut header).is_err() || header != *b"SQLite format 3\0" {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "malformed_database",
            "existing local file is not a SQLite database",
        ));
    }
    Ok(())
}

impl Adapter for SqliteAdapter {
    fn inspect_snapshot(
        &self,
        limits: crate::SnapshotLimits,
        inspect: &mut dyn FnMut(&mut dyn crate::SnapshotReader) -> Result<(), DactylError>,
    ) -> Result<(), DactylError> {
        if self.options.access_mode != AccessMode::ReadOnly {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::ReadOnly,
                "inspection_requires_read_only",
                "open a dedicated read-only route for snapshot inspection",
            ));
        }
        let connection = self.connection()?;
        inspection::inspect_snapshot(&connection, limits, inspect)
    }

    fn read(&self, sql: &str, params: &[Parameter]) -> Result<Rows, DactylError> {
        check_parameters(params)?;
        preflight_statement(&self.budget, sql, params)?;
        let connection = self.connection()?;
        let mut tracker = DecodedResultTracker::new(self.budget);
        query_rows_budgeted(&connection, sql, params, &mut tracker)
    }

    fn visit_rows(
        &self,
        sql: &str,
        params: &[Parameter],
        visitor: &mut dyn FnMut(&Row) -> Result<bool, DactylError>,
    ) -> Result<ScanOutcome, DactylError> {
        check_parameters(params)?;
        preflight_statement(&self.budget, sql, params)?;
        let connection = self.connection()?;
        let mut tracker = DecodedResultTracker::new(self.budget);
        visit_rows_budgeted(&connection, sql, params, &mut tracker, visitor)
    }

    fn write(&self, sql: &str, params: &[Parameter]) -> Result<WriteResult, DactylError> {
        ensure_writable(self.options.access_mode)?;
        check_parameters(params)?;
        preflight_statement(&self.budget, sql, params)?;
        let connection = self.connection()?;
        execute_write(&connection, sql, params)
    }

    fn atomic(&self, operations: &[Operation]) -> Result<AtomicResult, DactylError> {
        if operations.is_empty() {
            return Ok(AtomicResult::default());
        }

        let mutates = operations
            .iter()
            .any(|operation| operation.kind() != OperationKind::Read);
        if mutates {
            ensure_writable(self.options.access_mode)?;
        }
        for operation in operations {
            check_parameters(operation.params())?;
        }
        preflight_batch(&self.budget, operations)?;

        let connection = self.connection()?;
        if !mutates {
            // Wrap read-only multi-query batches in a deferred read snapshot so
            // all statements observe one coherent SQLite snapshot without
            // acquiring a write lock (parity with single-transaction remote
            // `/batch` reads; #166/#168).
            struct ReadSnapshotGuard<'a>(&'a SqliteConnection);
            impl Drop for ReadSnapshotGuard<'_> {
                fn drop(&mut self) {
                    let _ = exec_sql(self.0, "ROLLBACK");
                }
            }

            exec_sql(&connection, "BEGIN DEFERRED").map_err(|error| {
                prefix_local_preflight(
                    connection.error_from_failure("begin SQLite read snapshot", error),
                )
            })?;
            let _guard = ReadSnapshotGuard(&connection);
            let mut tracker = DecodedResultTracker::new(self.budget);
            let mut results = Vec::with_capacity(operations.len());
            for operation in operations {
                results.push(execute_operation(&connection, operation, &mut tracker)?);
            }
            return Ok(AtomicResult { results });
        }

        exec_sql(&connection, "BEGIN IMMEDIATE").map_err(|error| {
            prefix_local_preflight(connection.error_from_failure("begin SQLite transaction", error))
        })?;

        let mut tracker = DecodedResultTracker::new(self.budget);
        let result = (|| {
            let mut results = Vec::with_capacity(operations.len());
            for operation in operations {
                results.push(execute_operation(&connection, operation, &mut tracker)?);
            }
            Ok(AtomicResult { results })
        })();

        match result {
            Ok(value) => {
                if let Err(error) = exec_sql(&connection, "COMMIT") {
                    let commit_error =
                        connection.error_from_failure("commit SQLite transaction", error);
                    if exec_sql(&connection, "ROLLBACK").is_ok() {
                        Err(mark_local_rollback(commit_error))
                    } else {
                        Err(mark_remote_uncertain(commit_error))
                    }
                } else {
                    Ok(value)
                }
            }
            Err(error) => {
                if exec_sql(&connection, "ROLLBACK").is_ok() {
                    Err(mark_local_rollback(error))
                } else {
                    Err(mark_remote_uncertain(error))
                }
            }
        }
    }

    fn access_mode(&self) -> AccessMode {
        self.options.access_mode
    }

    fn has_table(&self, table: &str) -> Result<bool, DactylError> {
        let connection = self.connection()?;
        catalog_predicate(
            &connection,
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name IN (?1,?2))",
            &[
                Parameter::Text(table.into()),
                Parameter::Text(table.to_ascii_lowercase()),
            ],
        )
    }

    fn has_column(&self, table: &str, column: &str) -> Result<bool, DactylError> {
        let connection = self.connection()?;
        catalog_predicate(
            &connection,
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema AS s, pragma_table_info(s.name) AS c WHERE s.type='table' AND s.name NOT LIKE 'sqlite_%' AND s.name IN (?1,?2) AND c.name=?3)",
            &[
                Parameter::Text(table.into()),
                Parameter::Text(table.to_ascii_lowercase()),
                Parameter::Text(column.into()),
            ],
        )
    }

    fn inspect_schema(&self) -> Result<StoreSchema, DactylError> {
        let connection = self.connection()?;
        inspect_schema(&connection)
    }

    fn verify_integrity(&self) -> Result<IntegrityReport, DactylError> {
        let connection = self.connection()?;
        verify_integrity(&connection)
    }

    fn backup(&self, destination: &Path) -> Result<BackupResult, DactylError> {
        let connection = self.connection()?;
        backup_database(&connection, destination, self.options.lock_timeout)
    }

    fn recover_from_dump_reload(
        &mut self,
        options: &RecoveryOptions,
    ) -> Result<RecoveryResult, DactylError> {
        if self.options.access_mode == AccessMode::ReadOnly {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::ReadOnly,
                "read_only",
                "local preflight: SQLite recovery requires a read-write connection",
            ));
        }
        if has_other_connection(&self.path)? {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Conflict,
                "open_connections",
                "SQLite recovery requires all other Dactyl connections to be closed",
            ));
        }
        if options.journal_mode != RecoveryJournalMode::Delete {
            return Err(DactylError::adapter_with_code(
                AdapterErrorKind::Capability,
                "unsupported_recovery_journal_mode",
                "logical recovery currently activates DELETE journal mode only",
            ));
        }
        recover_database(self, options)
    }

    fn append_action_receipt(
        &self,
        req: &ActionReceiptAppendRequest,
    ) -> Result<ActionReceiptAppendOutcome, DactylError> {
        receipts::append_action_receipt(self, req)
    }

    fn reconcile_action_receipt(
        &self,
        stream_id: &str,
        action_nonce: &str,
        attempt_id: &str,
        expected_request_digest: Option<&str>,
    ) -> Result<ActionReceiptReconciliation, DactylError> {
        receipts::reconcile_action_receipt(
            self,
            stream_id,
            action_nonce,
            attempt_id,
            expected_request_digest,
        )
    }

    fn stream_action_receipts(
        &self,
        cursor: &ReceiptCursor,
    ) -> Result<ActionReceiptPage, DactylError> {
        receipts::stream_action_receipts(self, cursor)
    }
}

fn verify_integrity(connection: &SqliteConnection) -> Result<IntegrityReport, DactylError> {
    let rows = query_rows(connection, "PRAGMA integrity_check", &[])?;
    let messages = rows
        .iter()
        .map(|row| row_string(row, 0))
        .collect::<Result<Vec<_>, _>>()?;
    if messages.is_empty() || messages.iter().any(|message| message != "ok") {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Corrupt,
            "integrity_check_failed",
            format!(
                "SQLite integrity_check failed: {}",
                if messages.is_empty() {
                    "no result".to_string()
                } else {
                    messages.join("; ")
                }
            ),
        ));
    }
    Ok(IntegrityReport {
        journal_mode: pragma_text(connection, "journal_mode")?,
        user_version: pragma_integer(connection, "user_version")?,
        application_id: pragma_integer(connection, "application_id")?,
    })
}

fn pragma_text(connection: &SqliteConnection, name: &str) -> Result<String, DactylError> {
    let rows = query_rows(connection, &format!("PRAGMA {name}"), &[])?;
    rows.as_slice()
        .first()
        .and_then(|row| row_value(row, 0))
        .and_then(|value| value.as_str())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            adapter_error(
                AdapterErrorKind::Value,
                format!("SQLite PRAGMA {name} returned no text value"),
            )
        })
}

fn pragma_integer(connection: &SqliteConnection, name: &str) -> Result<i64, DactylError> {
    let rows = query_rows(connection, &format!("PRAGMA {name}"), &[])?;
    rows.as_slice()
        .first()
        .and_then(|row| row_value(row, 0))
        .and_then(|value| value.as_i64())
        .ok_or_else(|| {
            adapter_error(
                AdapterErrorKind::Value,
                format!("SQLite PRAGMA {name} returned no integer value"),
            )
        })
}

fn backup_database(
    source: &SqliteConnection,
    destination: &Path,
    lock_timeout: Duration,
) -> Result<BackupResult, DactylError> {
    if destination == Path::new(&source.path)
        || path_key(&source.path).as_ref() == path_key(&destination.to_string_lossy()).as_ref()
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Conflict,
            "backup_destination_is_source",
            "SQLite backup destination must differ from the active database",
        ));
    }
    ensure_parent(destination)?;
    ensure_absent(destination, "backup destination")?;
    ensure_absent(&sidecar_path(destination, "-wal"), "backup WAL sidecar")?;
    ensure_absent(&sidecar_path(destination, "-shm"), "backup SHM sidecar")?;

    let temporary = temporary_path(destination, "backup")?;
    let result = (|| {
        let api = source.api.clone();
        let database = open_database(&api, &temporary.to_string_lossy(), AccessMode::ReadWrite)?;
        let mut destination_connection = SqliteConnection {
            api,
            database,
            path: temporary.to_string_lossy().into_owned(),
        };
        configure_connection(
            &destination_connection,
            OpenOptions {
                access_mode: AccessMode::ReadWrite,
                lock_timeout,
            },
        )?;
        perform_backup(source, &destination_connection, lock_timeout)?;
        let destination_report = verify_integrity(&destination_connection)?;
        destination_connection.close()?;
        sync_database_files(&temporary, false)?;
        publish_temp_file(&temporary, destination)?;
        let bytes = fs::metadata(destination)
            .map_err(|error| storage_io("stat SQLite backup", error))?
            .len();
        Ok(BackupResult {
            destination: destination.to_string_lossy().into_owned(),
            source_journal_mode: pragma_text(source, "journal_mode")?,
            destination_journal_mode: destination_report.journal_mode,
            bytes,
        })
    })();

    if result.is_err() {
        let _ = remove_file_if_exists(&temporary);
        let _ = remove_file_if_exists(&sidecar_path(&temporary, "-wal"));
        let _ = remove_file_if_exists(&sidecar_path(&temporary, "-shm"));
    }
    result
}

fn perform_backup(
    source: &SqliteConnection,
    destination: &SqliteConnection,
    lock_timeout: Duration,
) -> Result<(), DactylError> {
    let main = CString::new("main").expect("static SQLite schema name has no NUL");
    let backup = unsafe {
        source.api.backup_init(
            destination.database,
            main.as_ptr(),
            source.database,
            main.as_ptr(),
        )
    };
    if backup.is_null() {
        let failure = unsafe { destination.api.failure(destination.database) };
        return Err(destination.error_from_failure("initialize SQLite online backup", failure));
    }

    let deadline = std::time::Instant::now() + lock_timeout;
    let mut result = Ok(());
    loop {
        let code = unsafe { source.api.backup_step(backup, 64) };
        match code {
            ffi::SQLITE_DONE => break,
            ffi::SQLITE_OK => continue,
            ffi::SQLITE_BUSY | ffi::SQLITE_LOCKED if std::time::Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            ffi::SQLITE_BUSY | ffi::SQLITE_LOCKED => {
                result = Err(DactylError::adapter_with_code(
                    AdapterErrorKind::Timeout,
                    "backup_timeout",
                    "SQLite online backup exceeded the configured lock timeout",
                ));
                break;
            }
            _ => {
                result = Err(destination.error("step SQLite online backup", code));
                break;
            }
        }
    }
    let finish_code = unsafe { source.api.backup_finish(backup) };
    if result.is_ok() && finish_code != ffi::SQLITE_OK {
        result = Err(destination.error("finish SQLite online backup", finish_code));
    }
    result
}

fn recover_database(
    adapter: &mut SqliteAdapter,
    options: &RecoveryOptions,
) -> Result<RecoveryResult, DactylError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        recovery::recover(adapter, options)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (adapter, options);
        Err(DactylError::adapter_with_code(
            AdapterErrorKind::Capability,
            "secure_recovery_unsupported",
            "secure SQLite recovery requires Unix permissions and atomic no-replace rename support",
        ))
    }
}

fn recovery_rollback_error(original: DactylError, rollback: DactylError) -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::Storage,
        "recovery_rollback_failed",
        format!("SQLite recovery failed: {original}; rollback failed: {rollback}"),
    )
}

fn perform_file_sync(path: &Path) -> Result<(), DactylError> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|error| storage_io("sync SQLite file", error))
}

fn sync_database_files(path: &Path, include_sidecars: bool) -> Result<(), DactylError> {
    perform_file_sync(path)?;
    if include_sidecars {
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = sidecar_path(path, suffix);
            if sidecar.exists() {
                perform_file_sync(&sidecar)?;
            }
        }
    }
    sync_parent(path)
}

fn sync_parent(path: &Path) -> Result<(), DactylError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| storage_io("sync SQLite database directory", error))
}

fn publish_temp_file(temporary: &Path, destination: &Path) -> Result<(), DactylError> {
    fs::rename(temporary, destination)
        .map_err(|error| storage_io("publish SQLite backup", error))?;
    if let Err(error) = sync_parent(destination) {
        let rollback = fs::rename(destination, temporary)
            .map_err(|rollback| storage_io("rollback SQLite backup publication", rollback));
        return match rollback {
            Ok(()) => Err(error),
            Err(rollback) => Err(recovery_rollback_error(error, rollback)),
        };
    }
    Ok(())
}

fn ensure_parent(path: &Path) -> Result<(), DactylError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|error| storage_io("create SQLite maintenance directory", error))?;
    }
    Ok(())
}

fn ensure_absent(path: &Path, description: &str) -> Result<(), DactylError> {
    if path.exists() {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Conflict,
            "path_exists",
            format!("{description} already exists: {}", path.display()),
        ));
    }
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> Result<(), DactylError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(storage_io("remove SQLite maintenance file", error)),
    }
}

fn temporary_path(base: &Path, label: &str) -> Result<PathBuf, DactylError> {
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    let file_name = base
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            adapter_error(
                AdapterErrorKind::InvalidOperation,
                "SQLite path is not valid UTF-8",
            )
        })?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for attempt in 0..32_u32 {
        let candidate = parent.join(format!(
            ".{file_name}.dactyl-{label}-{}-{}",
            std::process::id(),
            now.saturating_add(u128::from(attempt))
        ));
        match FsOpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(_) => return Ok(candidate),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(storage_io(
                    "create SQLite maintenance temporary file",
                    error,
                ))
            }
        }
    }
    Err(adapter_error(
        AdapterErrorKind::Storage,
        "could not allocate a unique SQLite maintenance temporary file",
    ))
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn storage_io(operation: &str, error: std::io::Error) -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::Storage,
        "filesystem_failure",
        format!("{operation}: {error}"),
    )
}

fn execute_operation(
    connection: &SqliteConnection,
    operation: &Operation,
    tracker: &mut DecodedResultTracker,
) -> Result<OperationResult, DactylError> {
    let first = first_word(operation.sql());
    match operation.kind() {
        OperationKind::Read => {
            if !is_query(first.as_deref()) {
                return Err(adapter_error(
                    AdapterErrorKind::InvalidOperation,
                    "read operation requires a query statement",
                ));
            }
            Ok(OperationResult::Rows(query_rows_budgeted(
                connection,
                operation.sql(),
                operation.params(),
                tracker,
            )?))
        }
        OperationKind::Write => Ok(OperationResult::Write(execute_write(
            connection,
            operation.sql(),
            operation.params(),
        )?)),
        OperationKind::Schema => {
            if !matches!(first.as_deref(), Some("create" | "alter" | "drop")) {
                return Err(adapter_error(
                    AdapterErrorKind::InvalidOperation,
                    "schema operation requires CREATE, ALTER, or DROP SQL",
                ));
            }
            if has_multiple_statements(operation.sql()) {
                if !operation.params().is_empty() {
                    return Err(adapter_error(
                        AdapterErrorKind::Capability,
                        "multi-statement schema SQL cannot bind parameters",
                    ));
                }
                exec_sql(connection, operation.sql()).map_err(|error| {
                    connection.error_from_failure("execute SQLite schema batch", error)
                })?;
                Ok(OperationResult::Write(WriteResult::default()))
            } else {
                Ok(OperationResult::Write(execute_write(
                    connection,
                    operation.sql(),
                    operation.params(),
                )?))
            }
        }
    }
}

fn execute_write(
    connection: &SqliteConnection,
    sql: &str,
    params: &[Parameter],
) -> Result<WriteResult, DactylError> {
    let mut statement = Statement::prepare(connection, sql)?;
    statement.bind_all(params)?;
    loop {
        match statement.step()? {
            ffi::SQLITE_ROW => continue,
            ffi::SQLITE_DONE => break,
            _ => unreachable!("Statement::step maps non-row/non-done to an error"),
        }
    }
    let affected_rows: u64 = unsafe { connection.api.changes64(connection.database) }
        .try_into()
        .unwrap_or_default();
    let generated_keys = if affected_rows > 0 && first_word(sql).as_deref() == Some("insert") {
        let rowid = unsafe { connection.api.last_insert_rowid(connection.database) };
        if rowid != 0 {
            vec![GeneratedKey::Integer(rowid)]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    Ok(WriteResult {
        affected_rows,
        generated_keys,
    })
}

fn query_rows_budgeted(
    connection: &SqliteConnection,
    sql: &str,
    params: &[Parameter],
    tracker: &mut DecodedResultTracker,
) -> Result<Rows, DactylError> {
    let mut rows = Vec::new();
    visit_rows_budgeted(connection, sql, params, tracker, &mut |row| {
        rows.push(row.clone());
        Ok(true)
    })?;
    Ok(Rows(rows))
}

fn visit_rows_budgeted(
    connection: &SqliteConnection,
    sql: &str,
    params: &[Parameter],
    tracker: &mut DecodedResultTracker,
    visitor: &mut dyn FnMut(&Row) -> Result<bool, DactylError>,
) -> Result<ScanOutcome, DactylError> {
    let mut statement = Statement::prepare(connection, sql)?;
    if !unsafe { connection.api.stmt_readonly(statement.statement) } {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::ReadOnly,
            "read_only",
            "local preflight: read operation cannot execute a mutating statement",
        ));
    }
    statement.bind_all(params)?;
    let column_count = unsafe { connection.api.column_count(statement.statement) }.max(0);
    let columns = (0..column_count)
        .map(|index| statement.column_name(index))
        .collect::<Result<Vec<_>, _>>()?;
    tracker.charge_columns(&columns)?;
    let mut rows = 0_u64;
    while statement.step()? == ffi::SQLITE_ROW {
        tracker.charge_row_overhead(&columns)?;
        for index in 0..column_count {
            let kind = unsafe { connection.api.column_type(statement.statement, index) };
            let (raw_bytes, is_blob) = match kind {
                ffi::SQLITE_NULL => (0_u64, false),
                ffi::SQLITE_INTEGER | ffi::SQLITE_FLOAT => (8_u64, false),
                ffi::SQLITE_TEXT => (
                    unsafe { connection.api.column_bytes(statement.statement, index) }.max(0)
                        as u64,
                    false,
                ),
                ffi::SQLITE_BLOB => (
                    unsafe { connection.api.column_bytes(statement.statement, index) }.max(0)
                        as u64,
                    true,
                ),
                _ => (8_u64, false),
            };
            tracker.charge_raw_cell(raw_bytes, is_blob)?;
        }
        let values = (0..column_count)
            .map(|index| statement.value(index))
            .collect::<Result<Vec<_>, _>>()?;
        let row = Row {
            columns: columns.clone(),
            values,
        };
        rows += 1;
        if !visitor(&row)? {
            return Ok(ScanOutcome {
                rows,
                complete: false,
            });
        }
    }
    Ok(ScanOutcome {
        rows,
        complete: true,
    })
}

fn query_rows(
    connection: &SqliteConnection,
    sql: &str,
    params: &[Parameter],
) -> Result<Rows, DactylError> {
    let mut statement = Statement::prepare(connection, sql)?;
    statement.bind_all(params)?;
    let column_count = unsafe { connection.api.column_count(statement.statement) };
    let columns = (0..column_count)
        .map(|index| statement.column_name(index))
        .collect::<Result<Vec<_>, _>>()?;
    let mut result_rows = Vec::new();
    while statement.step()? == ffi::SQLITE_ROW {
        let values = (0..column_count)
            .map(|index| statement.value(index))
            .collect::<Result<Vec<_>, _>>()?;
        result_rows.push(Row {
            columns: columns.clone(),
            values,
        });
    }
    Ok(Rows(result_rows))
}

struct Statement<'a> {
    connection: &'a SqliteConnection,
    statement: *mut ffi::sqlite3_stmt,
}

impl<'a> Statement<'a> {
    fn prepare(connection: &'a SqliteConnection, sql: &str) -> Result<Self, DactylError> {
        #[cfg(test)]
        CATALOG_TEST_PREPARES.with(|count| count.set(count.get() + 1));
        let sql = CString::new(sql).map_err(|_| {
            adapter_error(
                AdapterErrorKind::InvalidOperation,
                "SQL contains an interior NUL byte",
            )
        })?;
        let mut statement = std::ptr::null_mut();
        let code = unsafe {
            connection
                .api
                .prepare_v2(connection.database, sql.as_ptr(), &mut statement)
        };
        if code != ffi::SQLITE_OK {
            return Err(connection.error("prepare SQLite statement", code));
        }
        if statement.is_null() {
            return Err(adapter_error(
                AdapterErrorKind::Query,
                "SQLite returned an empty statement handle",
            ));
        }
        Ok(Self {
            connection,
            statement,
        })
    }

    fn bind_all(&mut self, params: &[Parameter]) -> Result<(), DactylError> {
        for (index, parameter) in params.iter().enumerate() {
            let index = c_int::try_from(index + 1).map_err(|_| {
                adapter_error(
                    AdapterErrorKind::InvalidOperation,
                    "too many SQLite parameters",
                )
            })?;
            let code = unsafe {
                match parameter {
                    Parameter::Null => self.connection.api.bind_null(self.statement, index),
                    Parameter::Bool(value) => {
                        self.connection
                            .api
                            .bind_int64(self.statement, index, i64::from(*value))
                    }
                    Parameter::Integer(value) => {
                        self.connection
                            .api
                            .bind_int64(self.statement, index, *value)
                    }
                    Parameter::Real(value) => {
                        self.connection
                            .api
                            .bind_double(self.statement, index, *value)
                    }
                    Parameter::Text(value) => self.connection.api.bind_text(
                        self.statement,
                        index,
                        value.as_ptr().cast(),
                        c_int::try_from(value.len()).map_err(|_| {
                            adapter_error(
                                AdapterErrorKind::Value,
                                "SQLite text parameter is too large",
                            )
                        })?,
                    ),
                    Parameter::Blob(value) => self.connection.api.bind_blob(
                        self.statement,
                        index,
                        value.as_ptr().cast::<c_void>(),
                        c_int::try_from(value.len()).map_err(|_| {
                            adapter_error(
                                AdapterErrorKind::Value,
                                "SQLite blob parameter is too large",
                            )
                        })?,
                    ),
                }
            };
            if code != ffi::SQLITE_OK {
                return Err(self.connection.error("bind SQLite parameter", code));
            }
        }
        Ok(())
    }

    fn step(&mut self) -> Result<c_int, DactylError> {
        let code = unsafe { self.connection.api.step(self.statement) };
        if matches!(code, ffi::SQLITE_ROW | ffi::SQLITE_DONE) {
            Ok(code)
        } else {
            Err(self.connection.error("step SQLite statement", code))
        }
    }

    #[allow(dead_code)]
    fn reset_and_clear(&mut self) -> Result<(), DactylError> {
        let reset = unsafe { self.connection.api.reset(self.statement) };
        if reset != ffi::SQLITE_OK {
            return Err(self.connection.error("reset SQLite statement", reset));
        }
        let clear = unsafe { self.connection.api.clear_bindings(self.statement) };
        if clear != ffi::SQLITE_OK {
            return Err(self
                .connection
                .error("clear SQLite statement bindings", clear));
        }
        Ok(())
    }

    fn column_name(&self, index: c_int) -> Result<String, DactylError> {
        let value = unsafe { self.connection.api.column_name(self.statement, index) };
        if value.is_null() {
            return Err(adapter_error(
                AdapterErrorKind::Value,
                "SQLite returned a null column name",
            ));
        }
        Ok(unsafe { std::ffi::CStr::from_ptr(value) }
            .to_string_lossy()
            .into_owned())
    }

    fn value(&self, index: c_int) -> Result<serde_json::Value, DactylError> {
        let kind = unsafe { self.connection.api.column_type(self.statement, index) };
        unsafe {
            match kind {
                ffi::SQLITE_NULL => Ok(serde_json::Value::Null),
                ffi::SQLITE_INTEGER => Ok(serde_json::Value::Number(
                    self.connection
                        .api
                        .column_int64(self.statement, index)
                        .into(),
                )),
                ffi::SQLITE_FLOAT => serde_json::Number::from_f64(
                    self.connection.api.column_double(self.statement, index),
                )
                .map(serde_json::Value::Number)
                .ok_or_else(|| {
                    adapter_error(AdapterErrorKind::Value, "SQLite returned a non-finite REAL")
                }),
                ffi::SQLITE_TEXT => {
                    let pointer = self.connection.api.column_text(self.statement, index);
                    let length = self.connection.api.column_bytes(self.statement, index);
                    if pointer.is_null() && length != 0 {
                        return Err(adapter_error(
                            AdapterErrorKind::Value,
                            "SQLite returned a null text pointer",
                        ));
                    }
                    if length == 0 {
                        return Ok(serde_json::Value::String(String::new()));
                    }
                    String::from_utf8(
                        std::slice::from_raw_parts(pointer, length.max(0) as usize).to_vec(),
                    )
                    .map(serde_json::Value::String)
                    .map_err(|error| {
                        adapter_error(
                            AdapterErrorKind::Value,
                            format!("SQLite returned invalid UTF-8 text: {error}"),
                        )
                    })
                }
                ffi::SQLITE_BLOB => {
                    let pointer = self.connection.api.column_blob(self.statement, index);
                    let length = self.connection.api.column_bytes(self.statement, index);
                    if pointer.is_null() && length != 0 {
                        return Err(adapter_error(
                            AdapterErrorKind::Value,
                            "SQLite returned a null blob pointer",
                        ));
                    }
                    if length == 0 {
                        return Ok(serde_json::Value::Array(Vec::new()));
                    }
                    Ok(serde_json::Value::Array(
                        std::slice::from_raw_parts(pointer.cast::<u8>(), length.max(0) as usize)
                            .iter()
                            .map(|byte| serde_json::Value::Number(u64::from(*byte).into()))
                            .collect(),
                    ))
                }
                _ => Err(adapter_error(
                    AdapterErrorKind::Value,
                    "SQLite returned an unknown value type",
                )),
            }
        }
    }
}

impl Drop for Statement<'_> {
    fn drop(&mut self) {
        if !self.statement.is_null() {
            unsafe {
                let _ = self.connection.api.finalize(self.statement);
            }
        }
    }
}

fn exec_sql(connection: &SqliteConnection, sql: &str) -> Result<(), ffi::SqliteFailure> {
    let sql = CString::new(sql).map_err(|_| ffi::SqliteFailure {
        code: ffi::SQLITE_ERROR,
        extended_code: ffi::SQLITE_ERROR,
        message: "SQL contains an interior NUL byte".to_string(),
    })?;
    let code = unsafe { connection.api.exec(connection.database, sql.as_ptr()) };
    if code == ffi::SQLITE_OK {
        Ok(())
    } else {
        Err(unsafe { connection.api.failure(connection.database) })
    }
}

impl SqliteConnection {
    fn error(&self, operation: &str, code: c_int) -> DactylError {
        map_sqlite_failure(
            operation,
            ffi::SqliteFailure {
                code,
                extended_code: unsafe { self.api.extended_errcode(self.database) },
                message: unsafe { self.api.failure(self.database).message },
            },
        )
    }

    fn error_from_failure(&self, operation: &str, failure: ffi::SqliteFailure) -> DactylError {
        map_sqlite_failure(operation, failure)
    }
}

fn map_sqlite_failure(operation: &str, failure: ffi::SqliteFailure) -> DactylError {
    let text = failure.message.to_ascii_lowercase();
    let (kind, code) = match failure.code {
        ffi::SQLITE_BUSY => (AdapterErrorKind::Busy, "busy"),
        ffi::SQLITE_LOCKED => (AdapterErrorKind::Locked, "locked"),
        ffi::SQLITE_READONLY => (AdapterErrorKind::ReadOnly, "read_only"),
        ffi::SQLITE_CONSTRAINT => {
            let code = if text.contains("foreign key") {
                "foreign_key_violation"
            } else if text.contains("not null") {
                "not_null_violation"
            } else if text.contains("unique") {
                "unique_violation"
            } else {
                "constraint_failed"
            };
            (AdapterErrorKind::Constraint, code)
        }
        ffi::SQLITE_NOTADB | ffi::SQLITE_CORRUPT => (AdapterErrorKind::Corrupt, "corrupt_database"),
        ffi::SQLITE_CANTOPEN => (AdapterErrorKind::Unavailable, "cannot_open"),
        ffi::SQLITE_TOOBIG => (AdapterErrorKind::Value, "value_too_large"),
        ffi::SQLITE_IOERR => (AdapterErrorKind::Storage, "storage_failure"),
        ffi::SQLITE_RANGE => (AdapterErrorKind::InvalidOperation, "invalid_parameters"),
        _ => (AdapterErrorKind::Query, "sqlite_error"),
    };
    DactylError::adapter_with_code(
        kind,
        code,
        format!(
            "{operation}: {} (extended code {})",
            failure.message, failure.extended_code
        ),
    )
}

fn catalog_predicate(
    connection: &SqliteConnection,
    sql: &str,
    params: &[Parameter],
) -> Result<bool, DactylError> {
    let rows = query_rows(connection, sql, params)?;
    let row = rows.as_slice().first().ok_or_else(|| {
        adapter_error(
            AdapterErrorKind::Value,
            "SQLite returned no catalog predicate",
        )
    })?;
    Ok(row_i64(row, 0)? != 0)
}

#[cfg(test)]
thread_local! {
    static CATALOG_TEST_PREPARES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn inspect_schema(connection: &SqliteConnection) -> Result<StoreSchema, DactylError> {
    let table_rows = query_rows(
        connection,
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        &[],
    )?;
    let mut tables = Vec::with_capacity(table_rows.len());
    let mut indexes = Vec::new();
    for row in table_rows.iter() {
        let table_name = row_string(row, 0)?;
        let table_indexes = indexes_for_table(connection, &table_name)?;
        let unique_columns = table_indexes
            .iter()
            .filter(|index| index.unique && index.columns.len() == 1)
            .flat_map(|index| index.columns.first().cloned())
            .collect::<Vec<_>>();
        let columns = columns_for_table(connection, &table_name, &unique_columns)?;
        let foreign_keys = foreign_keys_for_table(connection, &table_name)?;
        let count_sql = format!("SELECT COUNT(*) FROM {}", quote_identifier(&table_name));
        let count_rows = query_rows(connection, &count_sql, &[])?;
        let row_count = row_i64(
            count_rows.as_slice().first().ok_or_else(|| {
                adapter_error(AdapterErrorKind::Value, "SQLite returned no table count")
            })?,
            0,
        )?;
        tables.push(TableSchema {
            name: table_name.clone(),
            columns,
            unique_constraints: table_indexes
                .iter()
                .filter(|index| index.unique)
                .map(|index| index.columns.clone())
                .collect(),
            foreign_keys,
            row_count: u64::try_from(row_count).unwrap_or_default(),
        });
        indexes.extend(table_indexes.into_iter().map(|index| IndexSchema {
            name: index.name,
            table: table_name.clone(),
            columns: index.columns,
            unique: index.unique,
        }));
    }
    indexes.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(StoreSchema {
        format_version: SCHEMA_DESCRIPTION_VERSION,
        tables,
        indexes,
    })
}

#[derive(Debug)]
struct IndexInfo {
    name: String,
    unique: bool,
    columns: Vec<String>,
}

fn indexes_for_table(
    connection: &SqliteConnection,
    table_name: &str,
) -> Result<Vec<IndexInfo>, DactylError> {
    let sql = format!("PRAGMA index_list({})", quote_identifier(table_name));
    let rows = query_rows(connection, &sql, &[])?;
    let mut indexes = Vec::with_capacity(rows.len());
    for row in rows.iter() {
        let name = row_string(row, 1)?;
        let unique = row_i64(row, 2)? != 0;
        let sql = format!("PRAGMA index_info({})", quote_identifier(&name));
        let columns = query_rows(connection, &sql, &[])?
            .iter()
            .filter_map(|row| {
                row_value(row, 2).and_then(|value| value.as_str().map(ToOwned::to_owned))
            })
            .collect();
        indexes.push(IndexInfo {
            name,
            unique,
            columns,
        });
    }
    indexes.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(indexes)
}

fn columns_for_table(
    connection: &SqliteConnection,
    table_name: &str,
    unique_columns: &[String],
) -> Result<Vec<ColumnSchema>, DactylError> {
    let sql = format!("PRAGMA table_info({})", quote_identifier(table_name));
    query_rows(connection, &sql, &[])?
        .iter()
        .map(|row| {
            let name = row_string(row, 1)?;
            let default = row_value(row, 4)
                .and_then(|value| value.as_str())
                .map(default_value);
            Ok(ColumnSchema {
                unique: unique_columns.iter().any(|column| column == &name),
                name,
                primary_key: row_i64(row, 5)? != 0,
                not_null: row_i64(row, 3)? != 0,
                default,
            })
        })
        .collect()
}

fn foreign_keys_for_table(
    connection: &SqliteConnection,
    table_name: &str,
) -> Result<Vec<ForeignKeySchema>, DactylError> {
    let sql = format!("PRAGMA foreign_key_list({})", quote_identifier(table_name));
    let rows = query_rows(connection, &sql, &[])?;
    type ForeignKeyParts = (String, ForeignKeyAction, Vec<(i64, String, String)>);
    let mut grouped: BTreeMap<i64, ForeignKeyParts> = BTreeMap::new();
    for row in rows.iter() {
        let id = row_i64(row, 0)?;
        let sequence = row_i64(row, 1)?;
        let ref_table = row_string(row, 2)?;
        let column = row_string(row, 3)?;
        let ref_column = row_value(row, 4)
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_string();
        let action = row_string(row, 6)?;
        let entry = grouped
            .entry(id)
            .or_insert_with(|| (ref_table.clone(), foreign_key_action(&action), Vec::new()));
        entry.2.push((sequence, column, ref_column));
    }
    Ok(grouped
        .into_values()
        .map(|(ref_table, on_delete, mut columns)| {
            columns.sort_by_key(|(sequence, _, _)| *sequence);
            ForeignKeySchema {
                columns: columns
                    .iter()
                    .map(|(_, column, _)| column.clone())
                    .collect(),
                ref_table,
                ref_columns: columns
                    .iter()
                    .map(|(_, _, ref_column)| ref_column.clone())
                    .collect(),
                on_delete,
            }
        })
        .collect())
}

fn row_value(row: &Row, index: usize) -> Option<&serde_json::Value> {
    row.values.get(index)
}

fn row_string(row: &Row, index: usize) -> Result<String, DactylError> {
    row_value(row, index)
        .and_then(|value| value.as_str())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            adapter_error(
                AdapterErrorKind::Value,
                "SQLite catalog returned a non-text value",
            )
        })
}

fn row_i64(row: &Row, index: usize) -> Result<i64, DactylError> {
    row_value(row, index)
        .and_then(|value| value.as_i64())
        .ok_or_else(|| {
            adapter_error(
                AdapterErrorKind::Value,
                "SQLite catalog returned a non-integer value",
            )
        })
}

fn default_value(value: &str) -> serde_json::Value {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case("null") {
        serde_json::Value::Null
    } else if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        serde_json::Value::String(trimmed[1..trimmed.len() - 1].replace("''", "'"))
    } else if let Ok(value) = serde_json::from_str(trimmed) {
        value
    } else {
        serde_json::Value::String(trimmed.to_owned())
    }
}

fn foreign_key_action(action: &str) -> ForeignKeyAction {
    match action.to_ascii_uppercase().as_str() {
        "CASCADE" => ForeignKeyAction::Cascade,
        "SET NULL" => ForeignKeyAction::SetNull,
        "SET DEFAULT" => ForeignKeyAction::SetDefault,
        "NO ACTION" => ForeignKeyAction::NoAction,
        "RESTRICT" => ForeignKeyAction::Restrict,
        _ => ForeignKeyAction::NoAction,
    }
}

fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn adapter_error(kind: AdapterErrorKind, message: impl Into<String>) -> DactylError {
    DactylError::adapter(kind, message)
}

fn check_parameters(params: &[Parameter]) -> Result<(), DactylError> {
    if params
        .iter()
        .any(|param| matches!(param, Parameter::Real(value) if !value.is_finite()))
    {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Value,
            "unsupported_value",
            "non-finite real parameters are unsupported",
        ));
    }
    Ok(())
}

fn ensure_writable(mode: AccessMode) -> Result<(), DactylError> {
    if mode == AccessMode::ReadOnly {
        Err(DactylError::adapter_with_code(
            AdapterErrorKind::ReadOnly,
            "read_only",
            "local preflight: route is read-only",
        ))
    } else {
        Ok(())
    }
}

fn prefix_local_preflight(error: DactylError) -> DactylError {
    match error {
        DactylError::Adapter {
            kind,
            code,
            message,
        } if !message.starts_with("local preflight:")
            && !message.starts_with(crate::budget::LOCAL_PREFLIGHT_PREFIX) =>
        {
            DactylError::Adapter {
                kind,
                code,
                message: format!("local preflight: {message}"),
            }
        }
        other => other,
    }
}

fn first_word(sql: &str) -> Option<String> {
    sql.split_whitespace()
        .next()
        .map(|word| word.trim_matches(';').to_ascii_lowercase())
}

fn is_query(first: Option<&str>) -> bool {
    matches!(
        first,
        Some("select" | "with" | "pragma" | "explain" | "values")
    )
}

fn has_multiple_statements(sql: &str) -> bool {
    let mut quoted = false;
    let mut chars = sql.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\'' {
            if quoted && chars.peek() == Some(&'\'') {
                let _ = chars.next();
            } else {
                quoted = !quoted;
            }
        } else if character == ';' && !quoted && chars.clone().any(|next| !next.is_whitespace()) {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[path = "../../../tests/unit/sqlite_catalog.rs"]
mod catalog_tests;
