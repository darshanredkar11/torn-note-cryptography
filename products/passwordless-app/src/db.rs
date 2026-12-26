//! SQLite storage. Secrets are stored hashed (sessions, recovery codes) or encrypted (TOTP, note halves).

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    totp_secret BLOB,
    totp_confirmed INTEGER NOT NULL DEFAULT 0,
    totp_last_step INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    credential TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE TABLE IF NOT EXISTS recovery_codes (
    hash BLOB PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS books (
    c0 TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device TEXT NOT NULL,
    notes_used INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked INTEGER NOT NULL DEFAULT 0,
    -- This server's halves of the notes, encrypted. NULL once destroyed.
    halves BLOB,
    stolen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY,
    ref TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    method TEXT NOT NULL,
    device TEXT NOT NULL,
    book TEXT REFERENCES books(c0) ON DELETE CASCADE,
    passkey_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ends_at INTEGER NOT NULL
);
-- New devices waiting for a trusted one to let them in.
CREATE TABLE IF NOT EXISTS joins (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session BLOB NOT NULL UNIQUE REFERENCES sessions(token_hash) ON DELETE CASCADE,
    device TEXT NOT NULL,
    -- Shown on the new device only, and typed into the trusted one.
    code TEXT NOT NULL,
    tries INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    payee TEXT NOT NULL,
    amount_minor INTEGER NOT NULL,
    memo TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    decided_at INTEGER
);
CREATE TABLE IF NOT EXISTS activity (
    id INTEGER PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
CREATE INDEX IF NOT EXISTS books_user ON books(user_id);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS activity_user ON activity(user_id, id);
";

#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        // Overwrite what is deleted, so a destroyed half is not left in a free page.
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.execute_batch(SCHEMA)?;
        if conn.prepare("SELECT halves FROM books").is_err() {
            // Books from before notes were split have no server half, so none of them can go on.
            conn.execute_batch(
                "ALTER TABLE books ADD COLUMN halves BLOB;
                 ALTER TABLE books ADD COLUMN stolen INTEGER NOT NULL DEFAULT 0;
                 UPDATE books SET revoked = 1;",
            )?;
        }
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    /// Run `work` in one transaction, rolled back if it fails.
    pub fn tx<T, E: From<rusqlite::Error>>(
        &self,
        work: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let out = work(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Write everything into the main file and empty the write-ahead log, which keeps old copies of
    /// changed pages until then.
    pub fn forget_old_pages(&self) -> rusqlite::Result<()> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
    }

    /// First column of the first row, if there is one.
    pub fn get<T: rusqlite::types::FromSql>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> rusqlite::Result<Option<T>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut statement = conn.prepare_cached(sql)?;
        statement.query_row(params, |r| r.get(0)).optional()
    }

    pub fn all<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        row: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<Vec<T>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut statement = conn.prepare_cached(sql)?;
        let rows = statement.query_map(params, row)?.collect();
        rows
    }

    pub fn run(&self, sql: &str, params: impl rusqlite::Params) -> rusqlite::Result<usize> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut statement = conn.prepare_cached(sql)?;
        statement.execute(params)
    }

    pub fn log(&self, user: &str, kind: &str, detail: &str) -> rusqlite::Result<()> {
        self.run(
            "INSERT INTO activity (user_id, at, kind, detail) VALUES (?1, ?2, ?3, ?4)",
            (user, crate::now_ms() as i64, kind, detail),
        )?;
        // Keep the newest 200 entries per account.
        self.run(
            "DELETE FROM activity WHERE user_id = ?1 AND id <= (SELECT id FROM activity WHERE user_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET 200)",
            [user],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn books_from_before_split_notes_are_retired() {
        let path = std::env::temp_dir().join(format!("torn-note-old-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let old = SCHEMA.replace("    halves BLOB,\n    stolen INTEGER NOT NULL DEFAULT 0\n", "    unused INTEGER\n");
        assert_ne!(old, SCHEMA);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&old).unwrap();
        conn.execute_batch(
            "INSERT INTO users (id, username, created_at) VALUES ('u', 'ada', 1);
             INSERT INTO books (c0, user_id, device, created_at, expires_at) VALUES ('b', 'u', 'd', 1, 2);",
        )
        .unwrap();
        drop(conn);
        for _ in 0..2 {
            let db = Db::open(&path).unwrap();
            assert_eq!(db.get::<i64>("SELECT revoked FROM books WHERE halves IS NULL AND stolen = 0", []).unwrap(), Some(1));
        }
        let _ = std::fs::remove_file(&path);
    }
}
