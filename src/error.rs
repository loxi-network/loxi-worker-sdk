#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unauthorized,
    Correlation,
    Stale,
    Conflict,
    Busy,
    Missing,
    Limit,
    Unsupported,
    RecoveryOnly,
    Uncertain,
    Poisoned,
    Corrupt,
    Io,
    Core(loxi_core::Error),
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<loxi_core::Error> for Error {
    fn from(v: loxi_core::Error) -> Self {
        Self::Core(v)
    }
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid",
            Self::Unauthorized => "unauthorized",
            Self::Correlation => "correlation",
            Self::Stale => "stale",
            Self::Conflict => "conflict",
            Self::Busy => "busy",
            Self::Missing => "missing",
            Self::Limit => "limit",
            Self::Unsupported => "unsupported",
            Self::RecoveryOnly => "recovery_only",
            Self::Uncertain => "uncertain",
            Self::Poisoned => "poisoned",
            Self::Corrupt => "corrupt",
            Self::Io => "io",
            Self::Core(_) => "core_invalid",
        })
    }
}
impl std::error::Error for Error {}
