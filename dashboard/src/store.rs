//! Everything the importer must remember across restarts, as one key/value table.
//!
//! `room:<channel>` `event:<message>` `media:<url>` `user:<id>` (Matrix ID) `joined:<id>` `invite:<code>` `cursor:<channel>` `count:<channel>` ...

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use std::sync::Mutex;

pub struct Store(Mutex<Connection>);

impl Store {
    pub fn open(path: &str) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;",
        )?;
        Ok(Self(Mutex::new(db)))
    }

    pub fn get(&self, key: &str) -> Result<Option<String>> {
        let db = self.0.lock().unwrap();
        Ok(db.prepare_cached("SELECT v FROM kv WHERE k = ?")?.query_row([key], |r| r.get(0)).optional()?)
    }

    pub fn set(&self, key: &str, value: &str) -> Result<()> {
        let db = self.0.lock().unwrap();
        db.prepare_cached("INSERT OR REPLACE INTO kv VALUES (?, ?)")?.execute(params![key, value])?;
        Ok(())
    }

    pub fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().execute("DELETE FROM kv WHERE k = ?", [key])?;
        Ok(())
    }

    /// Values of every key starting with `prefix`.
    pub fn values(&self, prefix: &str) -> Result<Vec<String>> {
        let db = self.0.lock().unwrap();
        let mut query = db.prepare_cached("SELECT v FROM kv WHERE substr(k, 1, length(?1)) = ?1")?;
        let rows = query.query_map([prefix], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// What follows `prefix` in every key that starts with it.
    pub fn keys(&self, prefix: &str) -> Result<Vec<String>> {
        let db = self.0.lock().unwrap();
        let mut query = db.prepare_cached("SELECT substr(k, length(?1) + 1) FROM kv WHERE substr(k, 1, length(?1)) = ?1")?;
        let rows = query.query_map([prefix], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// Number stored under `key`, 0 when absent.
    pub fn num(&self, key: &str) -> Result<u64> {
        Ok(self.get(key)?.and_then(|v| v.parse().ok()).unwrap_or(0))
    }
}
