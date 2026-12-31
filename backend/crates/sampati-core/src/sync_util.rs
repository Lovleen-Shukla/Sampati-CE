//! Poison-tolerant lock helpers (issue #130).
//!
//! A thread panicking while holding a lock poisons it; the next
//! `.lock().expect(...)` then crashes the whole process, turning one
//! failed request into an outage. The data behind our locks (idle
//! database connections, the plugin registry, rate-limit counters)
//! stays structurally valid after such a panic, so recovering the
//! guard and carrying on is the graceful behaviour.

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

pub fn lock_recovering<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub fn read_recovering<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    match lock.read() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub fn write_recovering<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    match lock.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
