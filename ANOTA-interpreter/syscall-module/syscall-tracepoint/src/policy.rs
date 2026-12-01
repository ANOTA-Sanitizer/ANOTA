use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, ToSocketAddrs},
    path::{Component, Path, PathBuf},
};
use syscall_tracepoint_common::{syscall_name, Event, PATH_LEN};

pub const KIND_PATH: u16 = 1;
pub const KIND_PATH_DIR: u16 = 2;
pub const KIND_DOMAIN: u16 = 3;
pub const KIND_IP: u16 = 4;
pub const KIND_PROTOCOL: u16 = 5;
pub const KIND_HOST: u16 = 7;
pub const KIND_BASENAME: u16 = 8;
pub const FLAG_WILDCARD: u16 = 0x100;
pub const FLAG_ICASE: u16 = 0x200;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Qualifiers {
    #[serde(default)]
    pub mode_any: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(untagged)]
pub enum Entry {
    Plain(u16, String),
    Qualified(u16, String, Qualifiers),
}

impl Entry {
    fn parts(&self) -> (u16, &str, Option<&Qualifiers>) {
        match self {
            Entry::Plain(kind, value) => (*kind, value, None),
            Entry::Qualified(kind, value, q) => (*kind, value, Some(q)),
        }
    }
}

impl From<(u16, &str)> for Entry {
    fn from((kind, value): (u16, &str)) -> Self {
        Entry::Plain(kind, value.to_owned())
    }
}

pub type Rules = (Vec<Entry>, Vec<Entry>);

fn one() -> u32 {
    1
}

fn log() -> String {
    "log".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u32,
    pub action: String,
    pub pid: u32,
    #[serde(default)]
    pub blocked: Vec<String>,
    #[serde(default)]
    pub allowed: Vec<String>,
    #[serde(default)]
    pub operations: BTreeMap<String, Rules>,
    #[serde(default = "one")]
    pub policy_version: u32,
    #[serde(default = "log")]
    pub on_violation: String,
    #[serde(default)]
    pub builtin_rules: Vec<String>,
    #[serde(default)]
    pub toctou_sensitive: Vec<String>,
    #[serde(default)]
    pub toctou_sensitive_patterns: Vec<String>,
    #[serde(default)]
    pub import_marker: Option<String>,
}

impl Request {
    pub fn snapshot_key(&self, cwd: &Path) -> Result<String> {
        use std::os::unix::ffi::OsStrExt;
        let mut blocked = self.blocked.clone();
        let mut allowed = self.allowed.clone();
        blocked.sort();
        allowed.sort();
        Ok(serde_json::to_string(&(
            blocked,
            allowed,
            &self.operations,
            self.policy_version,
            &self.on_violation,
            cwd.as_os_str().as_bytes(),
        ))?)
    }
}

impl Default for Request {
    fn default() -> Self {
        Self {
            version: 1,
            action: String::new(),
            pid: 0,
            blocked: Vec::new(),
            allowed: Vec::new(),
            operations: BTreeMap::new(),
            policy_version: 1,
            on_violation: log(),
            builtin_rules: Vec::new(),
            toctou_sensitive: Vec::new(),
            toctou_sensitive_patterns: Vec::new(),
            import_marker: None,
        }
    }
}

pub fn parse_import_marker(text: &str) -> Result<[u64; 2]> {
    ensure!(
        text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid import_marker (expected 32 hex digits)"
    );
    Ok([
        u64::from_str_radix(&text[..16], 16)?,
        u64::from_str_radix(&text[16..], 16)?,
    ])
}

pub fn import_read(event: &Event, target: &Target) -> bool {
    !matches!(event.syscall, 59 | 322)
        && !target.roles.iter().any(|r| r == "WRITE" || r == "NETWORK")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Path,
    Ip,
    Protocol,
    Host,
}

#[derive(Clone, Debug)]
enum Seg {
    Any,
    Glob(Vec<u8>),
}

#[derive(Clone, Debug)]
enum Matcher {
    Legacy(Vec<u8>),
    LegacyDir(Vec<u8>),
    Exact(Vec<u8>),
    Dir(Vec<u8>),
    Segments(Vec<Seg>, u8),
    Basename(Vec<u8>),
    Cidr(IpAddr, u8),
    AnyIp,
}

#[derive(Clone, Debug)]
pub struct Pattern {
    family: Family,
    icase: bool,
    matcher: Matcher,
    mode_any: Option<u32>,
    source: String,
}

#[derive(Clone, Debug)]
struct ScopeRules {
    scope: String,
    allow: Vec<Pattern>,
    block: Vec<Pattern>,
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    blocked: Vec<String>,
    allowed: Vec<String>,
    operations: Vec<ScopeRules>,
    pub abort: bool,
    pub raise_requested: bool,
    pub deprecated: Vec<String>,
}

#[derive(Default, Debug)]
pub struct Observation {
    pub scopes: Vec<String>,
    pub groups: Vec<String>,
    pub paths: Vec<Target>,
    pub ips: Vec<Target>,
    pub protocols: Vec<Target>,
    pub incomplete: Vec<String>,
    pub mode: Option<u32>,
    pub umask: Option<u32>,
    pub umask_captured: bool,
    pub created: Option<bool>,
    pub created_mode: Option<u32>,
    pub operands: Vec<String>,
    pub operand_slots: Vec<usize>,
    pub deleted: Vec<String>,
    pub untrusted: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Target {
    pub value: String,
    pub roles: Vec<String>,
}

impl Target {
    #[cfg(test)]
    pub fn new(value: impl Into<String>, roles: &[&str]) -> Self {
        Self {
            value: value.into(),
            roles: roles.iter().map(|r| r.to_string()).collect(),
        }
    }
}

pub fn add_target(list: &mut Vec<Target>, value: String, roles: &[&str]) {
    let index = match list.iter().position(|t| t.value == value) {
        Some(i) => i,
        None => {
            list.push(Target {
                value,
                roles: Vec::new(),
            });
            list.len() - 1
        }
    };
    for role in roles {
        if !list[index].roles.iter().any(|r| r == role) {
            list[index].roles.push(role.to_string());
        }
    }
}

impl Observation {
    pub fn names(&self) -> Vec<String> {
        let mut names = self.scopes.clone();
        let roles = self
            .paths
            .iter()
            .chain(&self.ips)
            .chain(&self.protocols)
            .flat_map(|t| &t.roles);
        for name in self.groups.iter().chain(roles) {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        names
    }

    #[cfg(test)]
    pub fn path_values(&self) -> Vec<&str> {
        self.paths.iter().map(|t| t.value.as_str()).collect()
    }
}

pub fn normalize(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            other => result.push(other.as_os_str()),
        }
    }
    result
}


pub const TOCTOU_CHECK_USE: u8 = 1;
pub const TOCTOU_CREATE_RESTRICT: u8 = 2;

pub fn toctou_patterns(scope: &str) -> u8 {
    match scope {
        "TOCTOU" => TOCTOU_CHECK_USE | TOCTOU_CREATE_RESTRICT,
        "TOCTOU_CHECK" => TOCTOU_CHECK_USE,
        "TOCTOU_CREATE" => TOCTOU_CREATE_RESTRICT,
        _ => 0,
    }
}

fn name(value: &str, detector: bool) -> Result<String> {
    let upper = value.to_ascii_uppercase();
    let upper = if upper == "EXECV" {
        "EXECVE".into()
    } else {
        upper
    };
    ensure!(
        matches!(
            upper.as_str(),
            "FILE" | "NETWORK" | "READ" | "WRITE" | "OPEN"
        ) || (detector && toctou_patterns(&upper) != 0)
            || syscall_tracepoint_common::syscalls::NAMES
            .iter()
            .any(|(_, s)| *s == upper)
            || upper
                .strip_prefix("SYSCALL_")
                .is_some_and(|s| s.parse::<u64>().is_ok()),
        "unknown syscall or class: {value}"
    );
    Ok(upper)
}

fn lower(bytes: &[u8], icase: bool) -> Vec<u8> {
    if icase {
        bytes.to_ascii_lowercase()
    } else {
        bytes.to_vec()
    }
}

fn segments(value: &str, sep: u8, icase: bool) -> Result<Vec<Seg>> {
    let mut result = Vec::new();
    for part in value.as_bytes().split(|b| *b == sep) {
        if part == b"**" {
            result.push(Seg::Any);
        } else {
            ensure!(
                !part.windows(2).any(|w| w == b"**"),
                "'**' must be a whole {} in {value:?}",
                if sep == b'/' { "path segment" } else { "label" }
            );
            result.push(Seg::Glob(lower(part, icase)));
        }
    }
    Ok(result)
}

fn anchored(value: &str, cwd: &Path) -> String {
    let path = Path::new(value);
    let full = if path.is_absolute() {
        path.to_owned()
    } else {
        cwd.join(path)
    };
    normalize(&full).to_string_lossy().into_owned()
}

fn parse_cidr(value: &str) -> Result<Matcher> {
    if value == "*" {
        return Ok(Matcher::AnyIp);
    }
    if value.contains('*') {
        let parts: Vec<_> = value.split('.').collect();
        let numeric = parts.iter().take_while(|p| **p != "*").count();
        ensure!(
            !value.contains(':')
                && parts.len() <= 4
                && numeric < parts.len()
                && parts[numeric..].iter().all(|p| *p == "*"),
            "IP wildcard {value:?} is not a whole-octet IPv4 prefix; use CIDR notation"
        );
        let mut octets = [0u8; 4];
        for (i, p) in parts[..numeric].iter().enumerate() {
            octets[i] = p
                .parse()
                .with_context(|| format!("invalid IPv4 octet in {value:?}"))?;
        }
        return Ok(Matcher::Cidr(IpAddr::from(octets), 8 * numeric as u8));
    }
    let (address, prefix) = match value.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (value, None),
    };
    let address: IpAddr = address
        .parse()
        .with_context(|| format!("invalid IP address {value:?}"))?;
    let bits = if address.is_ipv4() { 32 } else { 128 };
    match prefix {
        None => {
            let address = canonical(address);
            let bits = if address.is_ipv4() { 32 } else { 128 };
            Ok(Matcher::Cidr(address, bits))
        }
        Some(p) => {
            let prefix: u8 = p
                .parse()
                .ok()
                .filter(|n| *n <= bits)
                .with_context(|| format!("invalid prefix length in {value:?}"))?;
            Ok(Matcher::Cidr(address, prefix))
        }
    }
}

fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn in_prefix(network: IpAddr, prefix: u8, address: IpAddr) -> bool {
    let (net, addr, bits): (u128, u128, u8) = match (network, address) {
        (IpAddr::V4(n), IpAddr::V4(a)) => (u32::from(n) as u128, u32::from(a) as u128, 32),
        (IpAddr::V6(n), IpAddr::V6(a)) => (u128::from(n), u128::from(a), 128),
        _ => return false,
    };
    if prefix == 0 {
        return true;
    }
    let shift = (bits - prefix) as u32;
    (net >> shift) == (addr >> shift)
}

fn host_name(value: &str) -> String {
    let lowered = value.to_ascii_lowercase();
    lowered.strip_suffix('.').unwrap_or(&lowered).to_owned()
}

#[allow(clippy::too_many_arguments)]
fn pattern(
    encoded: u16,
    value: &str,
    qualifiers: Option<&Qualifiers>,
    allow: bool,
    version: u32,
    cwd: &Path,
    in_process: bool,
    deprecated: &mut Vec<String>,
) -> Result<Vec<Pattern>> {
    let kind = encoded & 0xff;
    ensure!(
        encoded & !(0xff | FLAG_WILDCARD | FLAG_ICASE) == 0,
        "invalid policy kind {encoded}"
    );
    ensure!(
        !value.is_empty() && !value.contains('\0') && value.len() < PATH_LEN,
        "empty, NUL-containing, or overlong policy value"
    );
    let kind_base = encoded & 0xff;
    let mode_any = match qualifiers.and_then(|q| q.mode_any) {
        Some(bits) => {
            ensure!(!allow, "MODE_ANY qualifies BLOCK rules only");
            ensure!(
                matches!(kind_base, KIND_PATH | KIND_PATH_DIR | KIND_BASENAME),
                "MODE_ANY qualifies PATH or BASENAME rules only"
            );
            ensure!(
                (1..=0o7777).contains(&bits),
                "MODE_ANY must be a nonzero permission mask (at most 0o7777)"
            );
            Some(bits)
        }
        None => None,
    };
    let icase = encoded & FLAG_ICASE != 0;
    let v2 = version >= 2;
    let mut wild = value.contains('*');
    let source = value.to_owned();
    let make = |family, matcher| Pattern {
        family,
        icase,
        matcher,
        mode_any,
        source: source.clone(),
    };
    Ok(match kind {
        KIND_PATH | KIND_PATH_DIR => {
            if v2 {
                ensure!(
                    value.starts_with('/'),
                    "PATH {value:?} must be absolute under policy version 2; use BASENAME= for a file name"
                );
            }
            let path = anchored(value, cwd);
            wild = path.contains('*');
            if !v2 {
                if wild {
                    deprecated.push(format!("PATH {value:?}"));
                }
                if kind == KIND_PATH {
                    vec![make(Family::Path, Matcher::Legacy(lower(path.as_bytes(), icase)))]
                } else {
                    let mut dir = path;
                    if !dir.ends_with('/') {
                        dir.push('/');
                    }
                    let dir = lower(dir.as_bytes(), icase);
                    vec![make(
                        Family::Path,
                        if wild {
                            Matcher::Legacy(dir)
                        } else {
                            Matcher::LegacyDir(dir)
                        },
                    )]
                }
            } else if !wild {
                let bytes = lower(path.as_bytes(), icase);
                vec![make(
                    Family::Path,
                    if kind == KIND_PATH {
                        Matcher::Exact(bytes)
                    } else {
                        Matcher::Dir(bytes)
                    },
                )]
            } else {
                let mut segs = segments(&path, b'/', icase)?;
                if kind == KIND_PATH_DIR && path != "/" {
                    segs.push(Seg::Any);
                }
                vec![make(Family::Path, Matcher::Segments(segs, b'/'))]
            }
        }
        KIND_BASENAME => {
            ensure!(
                !value.contains('/') && value != "." && value != "..",
                "BASENAME {value:?} must be one file name"
            );
            if v2 {
                ensure!(!value.contains("**"), "'**' is invalid in BASENAME {value:?}");
            }
            vec![make(Family::Path, Matcher::Basename(lower(value.as_bytes(), icase)))]
        }
        KIND_DOMAIN => {
            ensure!(!icase, "ICASE does not apply to DOMAIN (names are case-insensitive)");
            ensure!(
                !wild,
                "wildcard DOMAIN is not observable in syscalls; use IP patterns"
            );
            let name = if v2 { host_name(value) } else { value.to_owned() };
            let addresses = (name.as_str(), 0)
                .to_socket_addrs()
                .context("resolve DOMAIN")?;
            let mut result = Vec::new();
            for addr in addresses {
                let ip = addr.ip();
                result.push(make(
                    Family::Ip,
                    if v2 {
                        let ip = canonical(ip);
                        Matcher::Cidr(ip, if ip.is_ipv4() { 32 } else { 128 })
                    } else {
                        Matcher::Legacy(ip.to_string().into_bytes())
                    },
                ));
            }
            ensure!(!result.is_empty(), "DOMAIN has no IP addresses");
            result
        }
        KIND_IP => {
            ensure!(!icase, "ICASE does not apply to IP");
            if v2 {
                vec![make(Family::Ip, parse_cidr(value)?)]
            } else {
                if wild || value.contains('/') {
                    deprecated.push(format!("IP {value:?}"));
                }
                vec![make(
                    Family::Ip,
                    Matcher::Legacy(value.to_ascii_lowercase().into_bytes()),
                )]
            }
        }
        KIND_PROTOCOL => {
            ensure!(!icase, "ICASE does not apply to PROTOCOL");
            if !v2 {
                vec![make(Family::Protocol, Matcher::Legacy(value.as_bytes().to_vec()))]
            } else if value == "*" {
                vec![make(Family::Protocol, Matcher::Legacy(b"*".to_vec()))]
            } else {
                ensure!(
                    value.parse::<u8>().is_ok_and(|n| n.to_string() == value),
                    "PROTOCOL {value:?} must be a canonical protocol number (0-255) or '*'"
                );
                vec![make(Family::Protocol, Matcher::Exact(value.as_bytes().to_vec()))]
            }
        }
        KIND_HOST if in_process => {
            if v2 {
                let name = host_name(value);
                let segs = segments(&name, b'.', true)?;
                ensure!(
                    segs.iter().all(|s| !matches!(s, Seg::Glob(g) if g.is_empty())),
                    "HOST {value:?} has an empty label"
                );
                vec![Pattern {
                    icase: true,
                    ..make(Family::Host, Matcher::Segments(segs, b'.'))
                }]
            } else {
                vec![Pattern {
                    icase: true,
                    ..make(
                        Family::Host,
                        Matcher::Legacy(value.to_ascii_lowercase().into_bytes()),
                    )
                }]
            }
        }
        6 | KIND_HOST => bail!("URL SCHEME/HOST rules are checked in-process, not by the daemon"),
        _ => bail!("invalid policy kind {encoded}"),
    })
}

impl Policy {
    pub fn compile(request: &Request, cwd: &Path) -> Result<Self> {
        Self::compile_for(request, cwd, false)
    }

    fn compile_for(request: &Request, cwd: &Path, in_process: bool) -> Result<Self> {
        ensure!(request.version == 1, "unsupported protocol version");
        ensure!(request.pid > 0, "pid must be positive");
        ensure!(
            matches!(request.policy_version, 1 | 2),
            "unsupported policy_version {} (expected 1 or 2)",
            request.policy_version
        );
        ensure!(
            request.blocked.len()
                + request.allowed.len()
                + request
                    .operations
                    .values()
                    .map(|(a, b)| a.len() + b.len())
                    .sum::<usize>()
                <= 4096,
            "too many policy rules"
        );
        ensure!(
            matches!(request.on_violation.as_str(), "log" | "abort" | "raise"),
            "unsupported response {:?} (expected log, abort or raise)",
            request.on_violation
        );
        let mut deprecated = Vec::new();
        let mut operations = Vec::new();
        for (scope, (allow, block)) in &request.operations {
            if toctou_patterns(&scope.to_ascii_uppercase()) != 0 {
                ensure!(allow.is_empty(), "{scope} supports BLOCK only");
                ensure!(
                    block.iter().all(|e| matches!(e, Entry::Plain(kind, _)
                        if matches!(kind & 0xff, KIND_PATH | KIND_PATH_DIR | KIND_BASENAME))),
                    "{scope} rules take PATH or BASENAME values without qualifiers"
                );
            }
            let mut compile = |entries: &[Entry], allow: bool| -> Result<Vec<Pattern>> {
                let mut result = Vec::new();
                for entry in entries {
                    let (kind, value, qualifiers) = entry.parts();
                    result.extend(pattern(
                        kind,
                        value,
                        qualifiers,
                        allow,
                        request.policy_version,
                        cwd,
                        in_process,
                        &mut deprecated,
                    )?);
                }
                Ok(result)
            };
            operations.push(ScopeRules {
                scope: if in_process && scope == "URL" {
                    scope.clone()
                } else {
                    name(scope, true)?
                },
                allow: compile(allow, true)?,
                block: compile(block, false)?,
            });
        }
        Ok(Self {
            blocked: request
                .blocked
                .iter()
                .map(|s| name(s, false))
                .collect::<Result<_>>()?,
            allowed: request
                .allowed
                .iter()
                .map(|s| name(s, false))
                .collect::<Result<_>>()?,
            operations,
            abort: request.on_violation == "abort",
            raise_requested: request.on_violation == "raise",
            deprecated,
        })
    }

    pub fn check_target(
        &self,
        scopes: &[String],
        family: Family,
        value: &str,
        mode: Option<u32>,
    ) -> Vec<String> {
        let mut reasons = Vec::new();
        for rules in &self.operations {
            if !scopes.contains(&rules.scope) {
                continue;
            }
            let same = |p: &&Pattern| p.family == family;
            let mode_ok = |p: &&Pattern| match p.mode_any {
                Some(bits) => mode.is_some_and(|m| m & bits != 0),
                None => true,
            };
            if let Some(p) = rules
                .block
                .iter()
                .filter(same)
                .find(|p| mode_ok(p) && p.matches(value))
            {
                let qualifier = match (p.mode_any, mode) {
                    (Some(bits), Some(m)) => format!("; MODE_ANY={bits:#o}, requested mode {m:#o}"),
                    _ => String::new(),
                };
                reasons.push(format!(
                    "{} target blocked: {value:?} (rule {:?}{qualifier})",
                    rules.scope, p.source
                ));
            } else {
                let mut allowed = rules.allow.iter().filter(same).peekable();
                if allowed.peek().is_some() && !allowed.any(|p| p.matches(value)) {
                    reasons.push(format!("{} target not in allow list: {value:?}", rules.scope));
                }
            }
        }
        reasons
    }

    pub fn constrains_with(&self, event: &Event, observation: &Observation, importing: bool) -> bool {
        if importing
            && !matches!(event.syscall, 59 | 322)
            && observation.ips.is_empty()
            && observation.protocols.is_empty()
            && !observation
                .names()
                .iter()
                .any(|n| n == "WRITE" || n == "NETWORK")
        {
            return false;
        }
        let raw = syscall_name(event.syscall)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("SYSCALL_{}", event.syscall));
        let names = observation.names();
        self.operations
            .iter()
            .any(|rules| rules.scope == raw || names.contains(&rules.scope))
    }

    pub fn toctou_rules(&self) -> [Vec<String>; 2] {
        [TOCTOU_CHECK_USE, TOCTOU_CREATE_RESTRICT].map(|pattern| {
            let mut rules: Vec<String> = self
                .operations
                .iter()
                .filter(|rules| toctou_patterns(&rules.scope) & pattern != 0)
                .flat_map(|rules| rules.block.iter().map(|p| format!("{p:?}")))
                .collect();
            rules.sort();
            rules.dedup();
            rules
        })
    }

    pub fn has_toctou(&self) -> bool {
        self.operations.iter().any(|rules| toctou_patterns(&rules.scope) != 0)
    }

    pub fn toctou(&self, path: &str) -> u8 {
        self.operations
            .iter()
            .map(|rules| (toctou_patterns(&rules.scope), rules))
            .filter(|(patterns, rules)| {
                *patterns != 0
                    && rules
                        .block
                        .iter()
                        .any(|p| p.family == Family::Path && p.matches(path))
            })
            .fold(0, |all, (patterns, _)| all | patterns)
    }

    #[cfg(test)]
    pub fn evaluate(&self, event: &Event, observation: &Observation) -> Vec<String> {
        self.evaluate_with(event, observation, false)
    }

    pub fn evaluate_with(&self, event: &Event, observation: &Observation, importing: bool) -> Vec<String> {
        let raw = syscall_name(event.syscall)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("SYSCALL_{}", event.syscall));
        let mut names = observation.names();
        names.push(raw.clone());
        let mut reasons = Vec::new();
        let syscall_reason = if self.blocked.iter().any(|n| names.contains(n)) {
            Some("syscall blocked")
        } else if !self.allowed.is_empty() && !self.allowed.iter().any(|n| names.contains(n)) {
            Some("syscall not in allow list")
        } else {
            None
        };
        if let Some(reason) = syscall_reason {
            let paths: Vec<_> = observation
                .paths
                .iter()
                .take(2)
                .map(|t| format!("{:?}", t.value))
                .collect();
            if paths.is_empty() {
                reasons.push(reason.to_string());
            } else {
                reasons.push(format!("{reason}; path={}", paths.join(",")));
            }
        }
        let mut operation = observation.scopes.clone();
        operation.push(raw.clone());
        for (family, targets) in [
            (Family::Path, &observation.paths),
            (Family::Ip, &observation.ips),
            (Family::Protocol, &observation.protocols),
        ] {
            for target in targets {
                if importing && family == Family::Path && import_read(event, target) {
                    continue;
                }
                let mut scopes = operation.clone();
                scopes.extend(target.roles.iter().cloned());
                let mode = if family == Family::Path { observation.mode } else { None };
                reasons.extend(self.check_target(&scopes, family, &target.value, mode));
            }
        }
        reasons
            .into_iter()
            .map(|reason| {
                format!(
                    "ANOTA_SYSCALL violation: pid={} tid={} {} ret={} ({})",
                    event.pid, event.tid, raw, event.result, reason
                )
            })
            .collect()
    }
}

impl Pattern {
    fn matches(&self, text: &str) -> bool {
        let folded;
        let bytes = if self.icase {
            folded = text.as_bytes().to_ascii_lowercase();
            &folded[..]
        } else {
            text.as_bytes()
        };
        match &self.matcher {
            Matcher::Legacy(p) => wildcard(p, bytes),
            Matcher::LegacyDir(dir) => {
                bytes == &dir[..dir.len() - 1] || bytes.starts_with(dir)
            }
            Matcher::Exact(p) => bytes == &p[..],
            Matcher::Dir(dir) => {
                dir == b"/"
                    || (bytes.starts_with(dir)
                        && (bytes.len() == dir.len() || bytes[dir.len()] == b'/'))
            }
            Matcher::Segments(segs, sep) => {
                let bytes = if *sep == b'.' {
                    bytes.strip_suffix(b".").unwrap_or(bytes)
                } else {
                    bytes
                };
                segments_match(segs, &split(bytes, *sep))
            }
            Matcher::Basename(p) => {
                let name = bytes.rsplit(|b| *b == b'/').next().unwrap_or(bytes);
                wildcard(p, name)
            }
            Matcher::Cidr(network, prefix) => text.parse::<IpAddr>().is_ok_and(|address| {
                in_prefix(*network, *prefix, address)
                    || in_prefix(*network, *prefix, canonical(address))
            }),
            Matcher::AnyIp => text.parse::<IpAddr>().is_ok(),
        }
    }
}

fn split(bytes: &[u8], sep: u8) -> Vec<&[u8]> {
    if sep == b'/' && bytes == b"/" {
        return vec![&bytes[..0]];
    }
    bytes.split(|b| *b == sep).collect()
}

fn segments_match(pattern: &[Seg], text: &[&[u8]]) -> bool {
    let (mut pi, mut ti, mut star, mut retry) = (0, 0, None, 0);
    while ti < text.len() {
        match pattern.get(pi) {
            Some(Seg::Any) => {
                star = Some(pi);
                pi += 1;
                retry = ti;
                continue;
            }
            Some(Seg::Glob(g)) if wildcard(g, text[ti]) => {
                pi += 1;
                ti += 1;
                continue;
            }
            _ => {}
        }
        match star {
            Some(s) => {
                retry += 1;
                ti = retry;
                pi = s + 1;
            }
            None => return false,
        }
    }
    while matches!(pattern.get(pi), Some(Seg::Any)) {
        pi += 1;
    }
    pi == pattern.len()
}

fn wildcard(p: &[u8], v: &[u8]) -> bool {
    let (mut pi, mut vi, mut star, mut retry) = (0, 0, None, 0);
    while vi < v.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            retry = vi;
        } else if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if let Some(s) = star {
            retry += 1;
            vi = retry;
            pi = s + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn validate_request(request: &Request) -> Result<()> {
    ensure!(
        request.version == 1 && request.pid > 0,
        "invalid version or pid"
    );
    match request.action.as_str() {
        "replace" | "stop" => Ok(()),
        _ => bail!("unknown action: {}", request.action),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn request() -> Request {
        Request {
            version: 1,
            action: "replace".into(),
            pid: 42,
            policy_version: 1,
            ..Request::default()
        }
    }
    fn event(nr: u64) -> Event {
        let mut e = Event::empty();
        e.syscall = nr;
        e.pid = 42;
        e
    }
    #[test]
    fn file_group_directory_boundary_and_deny_precedence() {
        let mut r = request();
        r.operations.insert(
            "FILE".into(),
            (
                vec![(2, "/safe/").into()],
                vec![(257, "/safe/*.key").into()],
            ),
        );
        let p = Policy::compile(&r, Path::new("/tmp")).unwrap();
        for (path, violations) in [("/safe/a", 0), ("/safe2/a", 1), ("/safe/a.key", 1)] {
            let o = Observation {
                paths: vec![Target::new(path, &["FILE"])],
                ..Default::default()
            };
            assert_eq!(p.evaluate(&event(257), &o).len(), violations);
        }
    }
    #[test]
    fn raw_syscall_alias_and_allow_list() {
        let mut r = request();
        r.blocked = vec!["execv".into()];
        let p = Policy::compile(&r, Path::new("/")).unwrap();
        let o = Observation {
            scopes: vec!["EXECVE".into()],
            ..Default::default()
        };
        assert_eq!(p.evaluate(&event(322), &o).len(), 1);
        r.blocked.clear();
        r.allowed = vec!["getpid".into()];
        let p = Policy::compile(&r, Path::new("/")).unwrap();
        assert!(p.evaluate(&event(39), &Observation::default()).is_empty());
        assert_eq!(p.evaluate(&event(110), &Observation::default()).len(), 1);
    }
    #[test]
    fn network_ip_and_protocol_are_independent_constraints() {
        for version in [1, 2] {
            let mut r = request();
            r.policy_version = version;
            r.operations.insert(
                "NETWORK".into(),
                (vec![(260, "127.*").into(), (5, "6").into()], vec![]),
            );
            let p = Policy::compile(&r, Path::new("/")).unwrap();
            let o = Observation {
                scopes: vec!["NETWORK".into()],
                ips: vec![Target::new("127.0.0.1", &[])],
                protocols: vec![Target::new("17", &[])],
                ..Default::default()
            };
            assert_eq!(p.evaluate(&event(42), &o).len(), 1);
        }
    }
    #[test]
    fn invalid_rules_are_rejected_and_relative_paths_are_anchored() {
        let mut r = request();
        r.blocked = vec!["typo".into()];
        assert!(Policy::compile(&r, Path::new("/")).is_err());
        r.blocked.clear();
        r.operations.insert(
            "CONNECT".into(),
            (vec![], vec![(3, "*.example.com").into()]),
        );
        assert!(Policy::compile(&r, Path::new("/")).is_err());
        r.operations.clear();
        r.operations
            .insert("READ".into(), (vec![], vec![(1, "../secret").into()]));
        let p = Policy::compile(&r, Path::new("/tmp/work")).unwrap();
        let o = Observation {
            paths: vec![Target::new("/tmp/secret", &["FILE", "READ"])],
            ..Default::default()
        };
        assert_eq!(p.evaluate(&event(0), &o).len(), 1);
        r.policy_version = 3;
        assert!(Policy::compile(&r, Path::new("/")).is_err());
    }
    #[test]
    fn version_one_reports_rules_whose_meaning_changes() {
        let mut r = request();
        r.operations.insert(
            "READ".into(),
            (vec![], vec![(257, "/a/*").into(), (1, "/b").into(), (4, "10.0.0.0/8").into()]),
        );
        let p = Policy::compile(&r, Path::new("/")).unwrap();
        assert_eq!(p.deprecated.len(), 2);
        r.policy_version = 2;
        assert!(Policy::compile(&r, Path::new("/")).unwrap().deprecated.is_empty());
    }
    #[test]
    fn wire_entries_with_qualifiers_parse_and_unknown_qualifiers_are_rejected() {
        let r: Request = serde_json::from_str(
            r#"{"version":1,"action":"replace","pid":1,"policy_version":2,
                "operations":{"WRITE":[[],[[1,"/a"],[1,"/b",{}]]]}}"#,
        )
        .unwrap();
        assert_eq!(r.operations["WRITE"].1.len(), 2);
        assert!(serde_json::from_str::<Request>(
            r#"{"version":1,"action":"replace","pid":1,
                "operations":{"WRITE":[[],[[1,"/b",{"bogus":1}]]]}}"#
        )
        .is_err());
        let r: Request =
            serde_json::from_str(r#"{"version":1,"action":"stop","pid":1}"#).unwrap();
        assert_eq!(r.policy_version, 1);
    }
    #[test]
    fn pattern_matching() {
        assert!(wildcard(b"a*b*c", b"abbbcc"));
        assert!(!wildcard(b"/safe/*", b"/safe2/a"));
        assert!(wildcard(b"*", b""));
        assert!(wildcard(b"a*", b"a"));
        let segs = segments("/a/**/b/**/c", b'/', false).unwrap();
        let path = |s: &'static str| split(s.as_bytes(), b'/');
        assert!(segments_match(&segs, &path("/a/b/c")));
        assert!(segments_match(&segs, &path("/a/x/b/y/z/c")));
        assert!(!segments_match(&segs, &path("/a/x/c")));
        let many = "/**/x".repeat(40) + "/y";
        let segs = segments(&many, b'/', false).unwrap();
        let text = "/x".repeat(2000);
        assert!(!segments_match(&segs, &path(Box::leak(text.into_boxed_str()))));
    }

    #[test]
    fn group_rules_apply_only_to_operands_in_that_role() {
        let mut r = request();
        r.operations
            .insert("READ".into(), (vec![], vec![(1, "/src").into(), (1, "/dst").into()]));
        r.operations
            .insert("WRITE".into(), (vec![], vec![(1, "/dst").into()]));
        let p = Policy::compile(&r, Path::new("/")).unwrap();
        let o = Observation {
            paths: vec![
                Target::new("/src", &["FILE", "WRITE"]),
                Target::new("/dst", &["FILE", "WRITE"]),
            ],
            ..Default::default()
        };
        let v = p.evaluate(&event(82), &o);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("WRITE target blocked: \"/dst\""));
        let o = Observation {
            paths: vec![
                Target::new("/dst", &["FILE", "WRITE"]),
                Target::new("/src", &["FILE", "READ"]),
            ],
            ..Default::default()
        };
        let v = p.evaluate(&event(40), &o);
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(v.iter().any(|m| m.contains("READ target blocked: \"/src\"")));
        assert!(!v.iter().any(|m| m.contains("READ target blocked: \"/dst\"")));
        let mut r = request();
        r.operations
            .insert("RENAME".into(), (vec![], vec![(1, "/src").into()]));
        let p = Policy::compile(&r, Path::new("/")).unwrap();
        let o = Observation {
            paths: vec![Target::new("/src", &["FILE", "WRITE"])],
            ..Default::default()
        };
        assert_eq!(p.evaluate(&event(82), &o).len(), 1);
    }
    #[test]
    fn syscall_level_violations_name_the_executable() {
        let mut r = request();
        r.blocked = vec!["execve".into()];
        let p = Policy::compile(&r, Path::new("/")).unwrap();
        let o = Observation {
            scopes: vec!["EXECVE".into()],
            paths: vec![Target::new("/usr/bin/id", &["FILE"])],
            ..Default::default()
        };
        let v = p.evaluate(&event(59), &o);
        assert_eq!(v.len(), 1);
        assert!(v[0].contains("syscall blocked; path=\"/usr/bin/id\""), "{v:?}");
    }

    #[test]
    fn snapshot_keys_are_lossless_for_non_utf8_cwds() {
        use std::os::unix::ffi::OsStrExt;
        let cwd = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xff\xfe"));
        let other = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xff\xfd"));
        let mut a = request();
        a.blocked = vec!["getppid".into()];
        let b = request();
        let (ka, kb) = (a.snapshot_key(cwd).unwrap(), b.snapshot_key(cwd).unwrap());
        assert_ne!(ka, kb);
        assert_ne!(ka, a.snapshot_key(other).unwrap());
        assert_eq!(ka, a.snapshot_key(cwd).unwrap());
    }
    #[test]
    fn mode_any_rules_apply_only_to_requested_modes() {
        let r: Request = serde_json::from_str(
            r#"{"version":1,"action":"replace","pid":1,"policy_version":2,
                "operations":{"WRITE":[[],[[2,"/data/",{"mode_any":63}]]]}}"#,
        )
        .unwrap();
        let p = Policy::compile(&r, Path::new("/")).unwrap();
        let observe = |mode| Observation {
            paths: vec![Target::new("/data/key", &["FILE", "OPEN", "WRITE"])],
            mode,
            ..Default::default()
        };
        let v = p.evaluate(&event(257), &observe(Some(0o644)));
        assert_eq!(v.len(), 1);
        assert!(v[0].contains("MODE_ANY=0o77, requested mode 0o644"), "{v:?}");
        assert!(p.evaluate(&event(257), &observe(Some(0o600))).is_empty());
        assert!(p.evaluate(&event(257), &observe(None)).is_empty());
    }

    fn encode(rule: &Value) -> u16 {
        let value = rule["value"].as_str().unwrap();
        let base = match rule["field"].as_str().unwrap() {
            "PATH" if value.ends_with('/') => KIND_PATH_DIR,
            "PATH" => KIND_PATH,
            "BASENAME" => KIND_BASENAME,
            "IP" => KIND_IP,
            "PROTOCOL" => KIND_PROTOCOL,
            "HOST" => KIND_HOST,
            other => panic!("unknown field {other}"),
        };
        let mut kind = base;
        if value.contains('*') {
            kind |= FLAG_WILDCARD;
        }
        if rule["icase"].as_bool().unwrap_or(false) {
            kind |= FLAG_ICASE;
        }
        kind
    }

    fn vector_request(rules: &[Value], version: u32) -> Result<Request> {
        let mut operations = serde_json::Map::new();
        for rule in rules {
            let flags = rule["wire"][0].as_u64().unwrap() as u16 & !0xff;
            assert!(
                flags & !(FLAG_WILDCARD | FLAG_ICASE) != 0
                    || encode(rule) == rule["wire"][0].as_u64().unwrap() as u16,
                "wire encoding of {rule}"
            );
            assert_eq!(rule["wire"][1], rule["value"]);
            if let Some(bits) = rule.get("mode_any") {
                assert_eq!(rule["wire"][2]["mode_any"], *bits, "{rule}");
            }
            let pair = operations
                .entry(rule["scope"].as_str().unwrap())
                .or_insert_with(|| serde_json::json!([[], []]));
            let side = match rule["side"].as_str().unwrap() {
                "allow" => 0,
                "block" => 1,
                side => panic!("unknown side {side}"),
            };
            pair[side].as_array_mut().unwrap().push(rule["wire"].clone());
        }
        let snapshot = serde_json::json!({
            "version": 1, "action": "replace", "pid": 42,
            "policy_version": version, "operations": operations,
        });
        Ok(serde_json::from_value(snapshot)?)
    }

    fn backends(case: &Value) -> (bool, bool) {
        let list: Vec<_> = case["backends"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b.as_str().unwrap())
            .collect();
        (list.contains(&"ebpf"), list.contains(&"inprocess"))
    }

    #[test]
    fn shared_policy_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("policy_vectors.json"))
                .unwrap();
        assert_eq!(vectors["schema_version"], 1);
        let kinds = &vectors["encoding"]["kinds"];
        for (name, code) in [
            ("PATH", KIND_PATH),
            ("PATH_DIR", KIND_PATH_DIR),
            ("DOMAIN", KIND_DOMAIN),
            ("IP", KIND_IP),
            ("PROTOCOL", KIND_PROTOCOL),
            ("HOST", KIND_HOST),
            ("BASENAME", KIND_BASENAME),
        ] {
            assert_eq!(kinds[name].as_u64().unwrap() as u16, code, "{name}");
        }
        assert_eq!(vectors["encoding"]["flags"]["WILDCARD"], FLAG_WILDCARD);
        assert_eq!(vectors["encoding"]["flags"]["ICASE"], FLAG_ICASE);
        let mut checked = 0;
        for case in vectors["cases"].as_array().unwrap() {
            let id = case["id"].as_str().unwrap();
            let (ebpf, inprocess) = backends(case);
            assert!(ebpf || inprocess, "{id}: no backend");
            let cwd = Path::new(case["cwd"].as_str().unwrap());
            for (key, version) in [("v1", 1), ("v2", 2)] {
                let checks: Vec<_> = case["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|c| c["expect"].get(key).is_some())
                    .collect();
                if checks.is_empty() {
                    continue;
                }
                let r = vector_request(case["rules"].as_array().unwrap(), version)
                    .unwrap_or_else(|e| panic!("{id} {key}: snapshot rejected: {e:#}"));
                let policy = Policy::compile_for(&r, cwd, !ebpf)
                    .unwrap_or_else(|e| panic!("{id} {key}: install failed: {e:#}"));
                for check in checks {
                    let scopes: Vec<String> = check["scopes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|s| s.as_str().unwrap().to_owned())
                        .collect();
                    let family = match check["field"].as_str().unwrap() {
                        "PATH" => Family::Path,
                        "IP" => Family::Ip,
                        "PROTOCOL" => Family::Protocol,
                        "HOST" => Family::Host,
                        other => panic!("{id}: unknown field {other}"),
                    };
                    let target = check["target"].as_str().unwrap();
                    let mode = check.get("mode").map(|m| m.as_u64().unwrap() as u32);
                    let reasons = policy.check_target(&scopes, family, target, mode);
                    let got = if reasons.is_empty() { "allow" } else { "block" };
                    assert_eq!(
                        got, check["expect"][key],
                        "{id} {key}: {target:?} in {scopes:?} -> {reasons:?}"
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 100, "only {checked} vector checks ran");
        for case in vectors["invalid"].as_array().unwrap() {
            let id = case["id"].as_str().unwrap();
            let (ebpf, _) = backends(case);
            for (key, version) in [("v1", 1), ("v2", 2)] {
                let Some(expected) = case["install"].get(key) else {
                    continue;
                };
                let result = vector_request(case["rules"].as_array().unwrap(), version)
                    .and_then(|r| Policy::compile_for(&r, Path::new("/work"), !ebpf));
                let got = if result.is_ok() { "ok" } else { "error" };
                assert_eq!(got, expected, "{id} {key}: {:?}", result.err());
            }
        }
    }
}
