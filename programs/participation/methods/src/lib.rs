//! The participation program's reproducibly built guest binary, packed as a [`Program`].

#[cfg(feature = "artifacts")]
pub use inner::*;

#[cfg(feature = "artifacts")]
mod inner {
    use std::borrow::Cow;

    use guests::{PARTICIPATION_ELF, PARTICIPATION_ID};
    use lee::program::Program;

    mod guests {
        include!(concat!(env!("OUT_DIR"), "/programs/participation/mod.rs"));
    }

    #[must_use]
    #[inline]
    pub const fn participation() -> Program {
        Program::new_unchecked(PARTICIPATION_ID, Cow::Borrowed(PARTICIPATION_ELF))
    }
}
