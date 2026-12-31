//! Accumulating startup configuration validation report.

use std::fmt;

/// Error returned when one or more configuration invariants fail validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub issues: Vec<String>,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "configuration validation failed ({} issue(s)):",
            self.issues.len()
        )?;
        for issue in &self.issues {
            writeln!(f, "  - {issue}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ValidationError {}

/// Multi-issue startup validator so operators fix every misconfiguration in one pass.
#[derive(Debug, Default, Clone)]
pub struct ValidationReport {
    issues: Vec<String>,
}

impl ValidationReport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, field: &str, message: impl Into<String>) {
        self.issues.push(format!("{field}: {}", message.into()));
    }

    pub fn require_nonzero(&mut self, field: &str, value: u64) {
        if value == 0 {
            self.push(field, "must be > 0");
        }
    }

    pub fn require_range_u64(&mut self, field: &str, value: u64, min: u64, max: u64) {
        if value < min || value > max {
            self.push(
                field,
                format!("value {value} out of allowed range [{min}, {max}]"),
            );
        }
    }

    pub fn require_non_empty(&mut self, field: &str, value: &str) {
        if value.trim().is_empty() {
            self.push(field, "must not be empty");
        }
    }

    pub fn require_tls_min_version(&mut self, field: &str, value: &str) {
        if !matches!(value, "1.2" | "1.3") {
            self.push(
                field,
                format!("unsupported TLS minimum {value:?}; use \"1.2\" or \"1.3\""),
            );
        }
    }

    pub fn is_ok(&self) -> bool {
        self.issues.is_empty()
    }

    pub fn finish(self) -> Result<(), ValidationError> {
        if self.issues.is_empty() {
            Ok(())
        } else {
            Err(ValidationError {
                issues: self.issues,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulates_multiple_issues() {
        let mut r = ValidationReport::new();
        r.require_nonzero("connect_timeout_ms", 0);
        r.require_range_u64("workers", 512, 1, 128);
        r.require_tls_min_version("network.tls.min_version", "1.0");
        let err = r.finish().unwrap_err();
        assert_eq!(err.issues.len(), 3);
    }
}
