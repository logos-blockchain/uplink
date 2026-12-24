//! Where an operator's claims resume.
//!
//! The cursor holds the first period that may still be open, and the first voucher index that may
//! still be in one. It is kept in a file next to the wallet's storage, for one program and one
//! voucher master key: a file for another starts over.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use borsh::{BorshDeserialize, BorshSerialize};
use lee::AccountId;
use participation_core::{FIRST_PERIOD, Period, VoucherCm};

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Cursor {
    pub open_from: Period,
    pub voucher_from: u64,
}

impl Default for Cursor {
    fn default() -> Self {
        Self {
            open_from: FIRST_PERIOD,
            voucher_from: 0,
        }
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
struct Stored {
    program: [u8; 32],
    key: VoucherCm,
    cursor: Cursor,
}

#[derive(Debug)]
pub struct CursorFile {
    path: PathBuf,
    program: AccountId,
    key: VoucherCm,
    cursor: Cursor,
}

impl CursorFile {
    /// Opens the cursor at `path` for `program` and the key identified by `key`; from the start if
    /// the file doesn't exist yet or is another's.
    pub fn open(path: &Path, program: AccountId, key: VoucherCm) -> Result<Self> {
        let cursor = match std::fs::read(path) {
            Ok(bytes) => {
                let stored: Stored = borsh::from_slice(&bytes)
                    .with_context(|| format!("{} is not a claim cursor", path.display()))?;
                if stored.program == *program.value() && stored.key == key {
                    stored.cursor
                } else {
                    Cursor::default()
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Cursor::default(),
            Err(error) => {
                return Err(error).with_context(|| format!("failed to read {}", path.display()));
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            program,
            key,
            cursor,
        })
    }

    #[must_use]
    pub const fn cursor(&self) -> Cursor {
        self.cursor
    }

    /// Moves the cursor to `cursor` and writes the file, replacing it whole.
    pub fn save(&mut self, cursor: Cursor) -> Result<()> {
        self.cursor = cursor;
        let stored = Stored {
            program: *self.program.value(),
            key: self.key,
            cursor,
        };
        let staged = self.path.with_extension("tmp");
        std::fs::write(&staged, borsh::to_vec(&stored)?)
            .with_context(|| format!("failed to write {}", staged.display()))?;
        std::fs::rename(&staged, &self.path)
            .with_context(|| format!("failed to replace {}", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    #[test]
    fn a_saved_cursor_reopens_only_for_its_program_and_key() {
        let dir = TempDir(
            std::env::temp_dir().join(format!("participation-cursor-{}", std::process::id())),
        );
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("cursor");
        let program = AccountId::new([9; 32]);
        let key = VoucherCm([1; 32]);

        let mut file = CursorFile::open(&path, program, key).unwrap();
        assert_eq!(file.cursor(), Cursor::default());
        let moved = Cursor {
            open_from: 4,
            voucher_from: 77,
        };
        file.save(moved).unwrap();

        assert_eq!(
            CursorFile::open(&path, program, key).unwrap().cursor(),
            moved
        );
        assert_eq!(
            CursorFile::open(&path, AccountId::new([8; 32]), key)
                .unwrap()
                .cursor(),
            Cursor::default()
        );
        assert_eq!(
            CursorFile::open(&path, program, VoucherCm([2; 32]))
                .unwrap()
                .cursor(),
            Cursor::default()
        );
    }
}
