use crate::{PassgateError, Result};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caveat {
    Exp(u64),
    Target(String),
    Model(String),
    MaxReq(u64),
}

#[derive(Debug, Clone)]
pub struct EvalContext<'a> {
    pub now_unix: u64,
    pub target: &'a str,
    pub model: Option<&'a str>,
    pub request_count: u64,
}

impl Caveat {
    pub fn parse(raw: &str) -> Result<Self> {
        let (k, v) = raw
            .split_once('=')
            .ok_or_else(|| PassgateError::InvalidCaveat(format!("missing '=' in '{raw}'")))?;
        if v.is_empty() || v.contains('\n') || v.contains('\r') {
            return Err(PassgateError::InvalidCaveat(format!(
                "invalid value in '{raw}'"
            )));
        }
        match k {
            "exp" => {
                let ts = v.parse::<u64>().map_err(|_| {
                    PassgateError::InvalidCaveat(format!("invalid exp timestamp '{v}'"))
                })?;
                Ok(Self::Exp(ts))
            }
            "target" => {
                if !v
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                {
                    return Err(PassgateError::InvalidCaveat(format!(
                        "invalid target name '{v}'"
                    )));
                }
                Ok(Self::Target(v.to_string()))
            }
            "model" => Ok(Self::Model(v.to_string())),
            "max_req" => {
                let n = v.parse::<u64>().map_err(|_| {
                    PassgateError::InvalidCaveat(format!("invalid max_req '{v}'"))
                })?;
                if n == 0 {
                    return Err(PassgateError::InvalidCaveat(
                        "max_req must be >= 1".to_string(),
                    ));
                }
                Ok(Self::MaxReq(n))
            }
            other => Err(PassgateError::InvalidCaveat(format!(
                "unknown caveat key '{other}'"
            ))),
        }
    }

    pub fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<()> {
        match self {
            Self::Exp(limit) => {
                if ctx.now_unix > *limit {
                    return Err(PassgateError::CaveatDenied(format!(
                        "lease expired ({} > {limit})",
                        ctx.now_unix
                    )));
                }
                Ok(())
            }
            Self::Target(expected) => {
                if ctx.target != expected {
                    return Err(PassgateError::CaveatDenied(format!(
                        "target '{}' not allowed (expected '{expected}')",
                        ctx.target
                    )));
                }
                Ok(())
            }
            Self::Model(pattern) => {
                let actual = ctx.model.ok_or_else(|| {
                    PassgateError::CaveatDenied(format!(
                        "request missing 'model' field required by caveat model={pattern}"
                    ))
                })?;
                if !model_matches(pattern, actual) {
                    return Err(PassgateError::CaveatDenied(format!(
                        "model '{actual}' denied by caveat model={pattern}"
                    )));
                }
                Ok(())
            }
            Self::MaxReq(limit) => {
                if ctx.request_count > *limit {
                    return Err(PassgateError::CaveatDenied(format!(
                        "request count {} exceeds max_req={limit}",
                        ctx.request_count
                    )));
                }
                Ok(())
            }
        }
    }
}

fn model_matches(pattern: &str, actual: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        actual.starts_with(prefix)
    } else {
        actual == pattern
    }
}

impl fmt::Display for Caveat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exp(ts) => write!(f, "exp={ts}"),
            Self::Target(t) => write!(f, "target={t}"),
            Self::Model(m) => write!(f, "model={m}"),
            Self::MaxReq(n) => write!(f, "max_req={n}"),
        }
    }
}
