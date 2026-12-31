//! Hardware-, cgroup-, and database-size-aware resource probing and auto-tuning calculator.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`) with zero C dependencies: on Linux, probes
//! `/proc/meminfo`, cgroup v2 (`memory.max`, `memory.high`, `memory.current`, `cpu.max`) and
//! cgroup v1 fallbacks, `/proc/self/limits` (`RLIMIT_NOFILE`, `RLIMIT_MEMLOCK`), `/proc/self/status`
//! (`VmRSS`), `/proc/self/mountinfo` + `/sys/block/*/queue/rotational`, and `.dinky` file sizes.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{DinkyConfig, DurabilityMode, IoEngineMode};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// High-level auto-tuning workload preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AutoTuneMode {
    /// Disabled: honor explicit / profile defaults verbatim.
    #[default]
    Off,
    /// In-process embedded library sharing RAM with a host application (default target: 15% RAM).
    Embedded,
    /// Edge / SBC / flash-backed host prioritizing low RAM and gentle write amplification (25% RAM).
    Edge,
    /// Balanced multi-database `dinky serve` daemon respecting cgroup `MemoryHigh`/`MemoryMax` (45% RAM).
    Server,
    /// Dedicated database host with minimal co-resident services (65% RAM).
    Dedicated,
}

impl AutoTuneMode {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "false" | "0" | "none" => Some(Self::Off),
            "embedded" => Some(Self::Embedded),
            "edge" | "edge-flash" => Some(Self::Edge),
            "server" | "auto" | "true" | "1" | "on" => Some(Self::Server),
            "dedicated" => Some(Self::Dedicated),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Embedded => "embedded",
            Self::Edge => "edge",
            Self::Server => "server",
            Self::Dedicated => "dedicated",
        }
    }

    pub fn default_ram_percent(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Embedded => 15,
            Self::Edge => 25,
            Self::Server => 45,
            Self::Dedicated => 65,
        }
    }
}

/// Declarative `[auto_tune]` configuration block in `dinkydb.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoTuneConfig {
    pub mode: AutoTuneMode,
    /// Optional explicit cap on effective RAM percentage (`5..=80`); `None` uses mode default.
    pub max_ram_percent: Option<u8>,
    /// Enable the periodic live RSS / WAL / snapshot stabilizer loop in `dinky serve`.
    pub dynamic_stabilizer: bool,
    /// Emit a structured summary of detected host resources and derived limits on startup.
    pub explain: bool,
}

impl Default for AutoTuneConfig {
    fn default() -> Self {
        Self {
            mode: AutoTuneMode::Off,
            max_ram_percent: None,
            dynamic_stabilizer: true,
            explain: true,
        }
    }
}

/// Coarse backing storage media classification for `data_dir` or `.dinky` file path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageClass {
    Nvme,
    Ssd,
    FlashSd,
    Hdd,
    Tmpfs,
    NetworkFs,
    Unknown,
}

impl StorageClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nvme => "nvme",
            Self::Ssd => "ssd",
            Self::FlashSd => "flash_sd",
            Self::Hdd => "hdd",
            Self::Tmpfs => "tmpfs",
            Self::NetworkFs => "network_fs",
            Self::Unknown => "unknown",
        }
    }
}

/// Detected host hardware, cgroup limits, OS process limits, and storage media class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostResources {
    pub host_ram_bytes: u64,
    pub available_ram_bytes: u64,
    /// Finite cgroup memory cap (`min(memory.max, memory.high)` on cgroup v2 or v1 limit).
    pub cgroup_ram_limit_bytes: Option<u64>,
    /// Effective RAM ceiling (`min(host_ram_bytes, cgroup_ram_limit_bytes)`).
    pub effective_ram_bytes: u64,
    pub cgroup_capped: bool,
    pub logical_cpus: usize,
    pub effective_cpus: usize,
    pub rlimit_nofile: u64,
    pub rlimit_memlock_bytes: Option<u64>,
    pub storage_class: StorageClass,
}

/// Observed database footprint at startup / open time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WorkloadSnapshot {
    pub db_count: usize,
    pub total_db_bytes: u64,
    pub largest_db_bytes: u64,
}

/// Explicit caller overrides that always take precedence over auto-derived limits.
#[derive(Debug, Clone, Copy, Default)]
pub struct AutoTuneOverrides {
    pub total_buffer_pool_mib: Option<usize>,
    pub max_connections: Option<usize>,
    pub max_open_dbs: Option<usize>,
    pub max_active_queries: Option<usize>,
    pub work_mem_bytes: Option<usize>,
    pub checkpoint_wal_bytes: Option<u64>,
    pub idle_connection_timeout_secs: Option<u64>,
    pub idle_in_tx_timeout_secs: Option<u64>,
    pub io_engine: Option<IoEngineMode>,
}

/// Resolved, self-consistent runtime tuning plan produced by [`compute_autotune_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoTunePlan {
    pub mode: AutoTuneMode,
    pub resources: HostResources,
    pub workload: WorkloadSnapshot,
    /// Total memory envelope targeted by `dinkydb` (MiB).
    pub total_budget_mib: usize,
    /// Shared page + swizzled buffer pool cap (MiB), split 5/7 raw pages + 2/7 swizzled nodes.
    pub buffer_pool_mib: usize,
    /// Shared raw page frame cap inside `FrameBudget`.
    pub raw_frame_pages: usize,
    /// Shared swizzled B+Tree node cap inside `FrameBudget` (no hardcoded 320-node cliff!).
    pub swizzled_node_cap: usize,
    /// Per-DB buffer pool soft cap (MiB).
    pub per_db_buffer_pool_mib: usize,
    /// Global query execution memory pool (bytes), shared across concurrent active queries.
    pub query_mem_pool_bytes: usize,
    /// Baseline per-query `work_mem_bytes` before dynamic pressure scaling.
    pub work_mem_bytes: usize,
    /// Maximum concurrent client connections accepted.
    pub max_connections: usize,
    /// Maximum concurrent heavy query executions (semaphore decoupled from idle sockets).
    pub max_active_queries: usize,
    /// Maximum simultaneously open `.dinky` database handles before LRU idle eviction.
    pub max_open_dbs: usize,
    /// WAL bytes written since last checkpoint before background auto-checkpoint triggers.
    pub checkpoint_wal_bytes: u64,
    /// Background checkpoint max dirty age in seconds.
    pub checkpoint_interval_secs: u64,
    /// Group-commit coalescing window in microseconds.
    pub group_commit_window_us: u64,
    /// Idle client connection timeout in seconds (`0` = disabled).
    pub idle_connection_timeout_secs: u64,
    /// Idle-in-transaction watchdog timeout in seconds (`0` = disabled) preventing MVCC GC pin.
    pub idle_in_tx_timeout_secs: u64,
    /// Resolved I/O backend preference (`true` = allow `io_uring`, `false` = lockless `PosixFileIo`).
    pub prefer_uring: bool,
    /// Hard RSS soft-pressure relief trigger (bytes, ~85% of `total_budget_mib`).
    pub rss_soft_limit_bytes: u64,
    /// Hard RSS admission-reject ceiling (bytes, ~95% of `total_budget_mib`).
    pub rss_hard_limit_bytes: u64,
}

impl AutoTunePlan {
    /// Formats a concise single-line operational summary suitable for startup logs and `--ai`.
    pub fn summary_line(&self) -> String {
        format!(
            "mode={} ram={}MiB(cgroup={}) cpus={}/{} disk={} dbs={}({}MiB) -> budget={}MiB pool={}MiB(raw={}pg,swiz={}) qpool={}MiB work_mem={}MiB conn={} active_q={} open_dbs={} wal={}MiB uring={}",
            self.mode.as_str(),
            self.resources.effective_ram_bytes / MIB,
            self.resources.cgroup_capped,
            self.resources.effective_cpus,
            self.resources.logical_cpus,
            self.resources.storage_class.as_str(),
            self.workload.db_count,
            self.workload.total_db_bytes / MIB,
            self.total_budget_mib,
            self.buffer_pool_mib,
            self.raw_frame_pages,
            self.swizzled_node_cap,
            self.query_mem_pool_bytes / (MIB as usize),
            (self.work_mem_bytes / (MIB as usize)).max(1),
            self.max_connections,
            self.max_active_queries,
            self.max_open_dbs,
            self.checkpoint_wal_bytes / MIB,
            self.prefer_uring,
        )
    }
}

impl HostResources {
    /// Probes live host RAM, cgroup v1/v2 limits, CPU quota, OS FD/memlock limits, and storage
    /// media class for `path` (a directory or `.dinky` file path).
    pub fn probe(path: Option<&Path>) -> Self {
        let logical_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .max(1);

        let (host_ram_bytes, available_ram_bytes) = probe_proc_meminfo();
        let cgroup_ram_limit_bytes = probe_cgroup_memory_limit();
        let (effective_ram_bytes, cgroup_capped) = match cgroup_ram_limit_bytes {
            Some(cg) if cg > 0 && cg < host_ram_bytes => (cg, true),
            _ => (host_ram_bytes, false),
        };

        let effective_cpus = match probe_cgroup_cpu_quota() {
            Some(cg_cpus) if cg_cpus > 0 => logical_cpus.min(cg_cpus).max(1),
            _ => logical_cpus,
        };

        let (rlimit_nofile, rlimit_memlock_bytes) = probe_proc_limits();
        let storage_class = path
            .map(probe_storage_class)
            .unwrap_or(StorageClass::Unknown);

        Self {
            host_ram_bytes,
            available_ram_bytes,
            cgroup_ram_limit_bytes,
            effective_ram_bytes,
            cgroup_capped,
            logical_cpus,
            effective_cpus,
            rlimit_nofile,
            rlimit_memlock_bytes,
            storage_class,
        }
    }
}

/// Scans a data directory or single `.dinky` file to measure current on-disk working-set footprint.
pub fn scan_workload_snapshot(path: &Path) -> WorkloadSnapshot {
    if path.is_file() {
        let len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        return WorkloadSnapshot {
            db_count: 1,
            total_db_bytes: len,
            largest_db_bytes: len,
        };
    }
    let mut snap = WorkloadSnapshot::default();
    if let Ok(entries) = fs::read_dir(path) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("dinky") {
                let len = ent.metadata().map(|m| m.len()).unwrap_or(0);
                snap.db_count += 1;
                snap.total_db_bytes = snap.total_db_bytes.saturating_add(len);
                snap.largest_db_bytes = snap.largest_db_bytes.max(len);
            }
        }
    }
    snap
}

/// Reads current process resident memory (in bytes) from Linux `/proc/self/status` (`VmRSS`)
/// and cgroup `memory.current` when available, returning `None` on non-Linux hosts.
pub fn probe_current_rss_bytes() -> Option<u64> {
    let vm_rss = probe_proc_self_vmrss();
    let cg_cur = probe_cgroup_memory_current();
    match (vm_rss, cg_cur) {
        // Use VmRSS when available; cgroup memory.current includes kernel page cache which is
        // reclaimable, whereas VmRSS tracks actual process heap/anon pressure accurately.
        (Some(rss), _) => Some(rss),
        (None, Some(cg)) => Some(cg),
        (None, None) => None,
    }
}

/// Computes a balanced, self-consistent [`AutoTunePlan`] from hardware resources, database sizes,
/// mode preset, and explicit user overrides.
pub fn compute_autotune_plan(
    cfg: &AutoTuneConfig,
    resources: HostResources,
    workload: WorkloadSnapshot,
    page_size_bytes: usize,
    durability: DurabilityMode,
    overrides: AutoTuneOverrides,
) -> AutoTunePlan {
    let mode = if cfg.mode == AutoTuneMode::Off {
        AutoTuneMode::Server
    } else {
        cfg.mode
    };
    let page_size = page_size_bytes.max(4096);
    let eff_ram = resources.effective_ram_bytes.max(128 * MIB);
    let eff_cpus = resources.effective_cpus.max(1);

    // 1. Derive hardware RAM envelope, always reserving headroom so OS + allocator + sockets never OOM.
    let pct = cfg
        .max_ram_percent
        .unwrap_or_else(|| mode.default_ram_percent())
        .clamp(5, 80) as u64;
    let hw_target_bytes = (eff_ram.saturating_mul(pct)) / 100;
    let min_headroom = match mode {
        AutoTuneMode::Dedicated => (eff_ram / 5).max(128 * MIB),
        AutoTuneMode::Server => (eff_ram / 3).max(96 * MIB),
        AutoTuneMode::Edge => (eff_ram / 2).max(64 * MIB),
        AutoTuneMode::Embedded | AutoTuneMode::Off => (eff_ram * 3 / 5).max(64 * MIB),
    };
    let hw_ceiling_bytes = eff_ram.saturating_sub(min_headroom).max(32 * MIB);
    let hw_budget_bytes = hw_target_bytes.min(hw_ceiling_bytes).max(32 * MIB);

    // 2. DB-size-aware sizing: avoid over-allocating huge caches for tiny databases while giving
    //    headroom to grow smoothly as databases expand.
    let db_aware_floor = match mode {
        AutoTuneMode::Embedded => 16 * MIB,
        AutoTuneMode::Edge => 32 * MIB,
        AutoTuneMode::Server => 64 * MIB,
        AutoTuneMode::Dedicated => 128 * MIB,
        AutoTuneMode::Off => 64 * MIB,
    };
    let db_driven_bytes = if workload.total_db_bytes == 0 {
        // Fresh data_dir: start moderately sized (up to 256 MiB) and let users/restarts grow.
        hw_budget_bytes.min(256 * MIB).max(db_aware_floor)
    } else {
        // 1.5x total DB bytes + 32 MiB growth slack, bounded by `hw_budget_bytes`.
        let working = workload
            .total_db_bytes
            .saturating_mul(3)
            .saturating_div(2)
            .saturating_add(32 * MIB);
        working.clamp(db_aware_floor, hw_budget_bytes)
    };

    let auto_total_budget_mib = (db_driven_bytes / MIB).clamp(24, 32 * 1024) as usize;
    let buffer_pool_mib = overrides.total_buffer_pool_mib.unwrap_or_else(|| {
        // ~72% of total budget goes to shared raw frames + swizzled B+Tree nodes.
        ((auto_total_budget_mib * 72) / 100).max(16)
    });
    let total_budget_mib = if overrides.total_buffer_pool_mib.is_some() {
        ((buffer_pool_mib * 100) / 72).max(buffer_pool_mib + 16)
    } else {
        auto_total_budget_mib
    };

    // 3. Partition `buffer_pool_mib` into raw page frames (5/8) and swizzled B+Tree nodes (3/8,
    //    ~2.5x page expansion). Removes the old 320-node hardcoded ceiling so big servers scale!
    let pool_bytes = buffer_pool_mib.saturating_mul(MIB as usize);
    let raw_frame_pages = ((pool_bytes * 5 / 8) / page_size).max(64);
    let swizzled_budget_bytes = (pool_bytes * 3) / 8;
    let est_swizzled_node_bytes = (page_size * 5) / 2;
    let swizzled_node_cap = (swizzled_budget_bytes / est_swizzled_node_bytes).clamp(32, 32_768);

    // Per-DB cap: allow a single dominant DB up to 65% of the pool when multiple DBs exist, or 100% if solo.
    let per_db_buffer_pool_mib = if workload.db_count <= 1 {
        buffer_pool_mib.max(4)
    } else {
        ((buffer_pool_mib * 65) / 100).max(4)
    };

    // 4. Co-tune active query concurrency + query memory pool + per-query `work_mem_bytes`.
    let max_active_queries = overrides
        .max_active_queries
        .unwrap_or_else(|| (eff_cpus * 2).clamp(2, 32));
    let query_mem_pool_bytes = ((total_budget_mib.saturating_mul(MIB as usize) * 16) / 100)
        .clamp(4 * MIB as usize, 4 * GIB as usize);
    let auto_work_mem =
        (query_mem_pool_bytes / max_active_queries.max(1)).clamp(MIB as usize, 64 * MIB as usize);
    let work_mem_bytes = overrides.work_mem_bytes.unwrap_or(auto_work_mem);

    // 5. Derive `max_connections` and `max_open_dbs` strictly within `RLIMIT_NOFILE` and stack RAM.
    let nofile = resources.rlimit_nofile.max(256) as usize;
    let fd_conn_cap = (nofile / 4).clamp(16, 512);
    // Reserve ~2 MiB budget headroom per connection slot on tight cgroups.
    let mem_conn_cap = (total_budget_mib / 2).clamp(32, 512);
    let max_connections = overrides
        .max_connections
        .unwrap_or_else(|| fd_conn_cap.min(mem_conn_cap).max(32));

    let fd_for_dbs = nofile.saturating_sub(max_connections).saturating_sub(64);
    let auto_open_dbs = (fd_for_dbs / 3).clamp(8, 256);
    let max_open_dbs = overrides.max_open_dbs.unwrap_or(auto_open_dbs);

    // 6. WAL checkpoint threshold & group-commit window tuned to storage media + budget + DB size.
    let auto_wal_bytes = {
        let by_budget = ((total_budget_mib as u64) * MIB) / 12;
        let by_db = if workload.largest_db_bytes > 0 {
            (workload.largest_db_bytes / 16).max(4 * MIB)
        } else {
            8 * MIB
        };
        let storage_cap = match resources.storage_class {
            StorageClass::FlashSd | StorageClass::Hdd => 16 * MIB,
            StorageClass::Nvme | StorageClass::Tmpfs => 128 * MIB,
            _ => 64 * MIB,
        };
        by_budget
            .min(by_db)
            .min(storage_cap)
            .clamp(4 * MIB, 128 * MIB)
    };
    let checkpoint_wal_bytes = overrides.checkpoint_wal_bytes.unwrap_or(auto_wal_bytes);
    let checkpoint_interval_secs = match resources.storage_class {
        StorageClass::FlashSd | StorageClass::Hdd => 45,
        StorageClass::Nvme | StorageClass::Tmpfs => 20,
        _ => 30,
    };
    let group_commit_window_us = match durability {
        DurabilityMode::StrictFsync => 0,
        _ => match resources.storage_class {
            StorageClass::Nvme | StorageClass::Tmpfs => 250,
            StorageClass::Ssd => 750,
            StorageClass::FlashSd | StorageClass::Hdd => 2_000,
            StorageClass::NetworkFs | StorageClass::Unknown => 1_000,
        },
    };

    // 7. Auto-select `io_uring` vs lockless `PosixFileIo`:
    //    `IoUringFileIo` holds a per-DB ring + FD + locked kernel pages + per-DB mutex. For
    //    multi-DB servers (>6 DBs) or low `RLIMIT_MEMLOCK` (<64 MiB), lockless `pread`/`pwrite`
    //    avoids FD/memlock pressure and gives better multi-reader concurrency.
    let prefer_uring = match overrides.io_engine.unwrap_or(IoEngineMode::Auto) {
        IoEngineMode::Posix => false,
        IoEngineMode::IoUringDirect => true,
        IoEngineMode::Auto => {
            let memlock_ok = resources.rlimit_memlock_bytes.is_none_or(|b| b >= 64 * MIB);
            let db_count_ok = workload.db_count <= 6 && max_open_dbs <= 16;
            let media_ok = matches!(
                resources.storage_class,
                StorageClass::Nvme | StorageClass::Ssd | StorageClass::Unknown
            );
            mode != AutoTuneMode::Server && memlock_ok && db_count_ok && media_ok
        }
    };

    let idle_connection_timeout_secs = overrides.idle_connection_timeout_secs.unwrap_or(300);
    let idle_in_tx_timeout_secs = overrides.idle_in_tx_timeout_secs.unwrap_or(30);

    // 8. Soft/hard RSS watermarks for the live stabilizer (always strictly below cgroup limit).
    let rss_ceiling = if resources.cgroup_capped {
        // Leave 12% margin below cgroup MemoryHigh/MemoryMax to prevent kernel throttling/OOM.
        (eff_ram * 88) / 100
    } else {
        ((total_budget_mib as u64) * MIB * 135) / 100
    };
    let rss_soft_limit_bytes = ((rss_ceiling * 82) / 100).max(32 * MIB);
    let rss_hard_limit_bytes = ((rss_ceiling * 94) / 100).max(rss_soft_limit_bytes + 8 * MIB);

    AutoTunePlan {
        mode,
        resources,
        workload,
        total_budget_mib,
        buffer_pool_mib,
        raw_frame_pages,
        swizzled_node_cap,
        per_db_buffer_pool_mib,
        query_mem_pool_bytes,
        work_mem_bytes,
        max_connections,
        max_active_queries,
        max_open_dbs,
        checkpoint_wal_bytes,
        checkpoint_interval_secs,
        group_commit_window_us,
        idle_connection_timeout_secs,
        idle_in_tx_timeout_secs,
        prefer_uring,
        rss_soft_limit_bytes,
        rss_hard_limit_bytes,
    }
}

/// Applies embedded auto-tuning directly onto a [`DinkyConfig`] for a single `.dinky` file path
/// when `config.auto_tune.mode != AutoTuneMode::Off`. Returns the resolved [`AutoTunePlan`].
pub fn apply_embedded_autotune(config: &mut DinkyConfig, db_path: &Path) -> Option<AutoTunePlan> {
    if config.auto_tune.mode == AutoTuneMode::Off {
        return None;
    }
    let probe_path = if db_path.exists() {
        db_path
    } else {
        db_path.parent().unwrap_or(db_path)
    };
    let resources = HostResources::probe(Some(probe_path));
    let workload = scan_workload_snapshot(db_path);
    let overrides = AutoTuneOverrides {
        work_mem_bytes: config.work_mem_bytes,
        io_engine: Some(config.io_engine),
        ..Default::default()
    };
    let plan = compute_autotune_plan(
        &config.auto_tune,
        resources,
        workload,
        config.page_size_bytes,
        config.durability,
        overrides,
    );
    config.buffer_pool_mib = plan.buffer_pool_mib;
    config.wal_max_mib = ((plan.checkpoint_wal_bytes / MIB) as usize).max(4);
    config.group_commit_window_us = plan.group_commit_window_us;
    if config.work_mem_bytes.is_none() {
        config.work_mem_bytes = Some(plan.work_mem_bytes);
    }
    if config.io_engine == IoEngineMode::Auto {
        config.io_engine = if plan.prefer_uring {
            IoEngineMode::IoUringDirect
        } else {
            IoEngineMode::Posix
        };
    }
    Some(plan)
}

// ======================================================================
// Pure-Rust Linux `/proc` & `/sys` Probing Helpers (`#![forbid(unsafe_code)]`)
// ======================================================================

fn probe_proc_meminfo() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = fs::read_to_string("/proc/meminfo") {
            let mut total_kib = 0u64;
            let mut avail_kib = 0u64;
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    total_kib = parse_first_u64(rest).unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    avail_kib = parse_first_u64(rest).unwrap_or(0);
                }
            }
            if total_kib > 0 {
                let total = total_kib.saturating_mul(1024);
                let avail = if avail_kib > 0 {
                    avail_kib.saturating_mul(1024)
                } else {
                    total / 2
                };
                return (total, avail);
            }
        }
    }
    // Safe portable fallback when `/proc/meminfo` is unavailable (macOS/Windows/restricted sandbox).
    (2 * GIB, GIB)
}

fn probe_proc_self_vmrss() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let text = fs::read_to_string("/proc/self/status").ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                return parse_first_u64(rest).map(|kib| kib.saturating_mul(1024));
            }
        }
    }
    None
}

fn probe_proc_limits() -> (u64, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = fs::read_to_string("/proc/self/limits") {
            let mut nofile = 1024u64;
            let mut memlock: Option<u64> = None;
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("Max open files") {
                    if let Some(v) = parse_limit_soft(rest) {
                        nofile = v;
                    }
                } else if let Some(rest) = line.strip_prefix("Max locked memory") {
                    memlock = parse_limit_soft(rest);
                }
            }
            return (nofile, memlock);
        }
    }
    (4096, None)
}

fn parse_limit_soft(rest: &str) -> Option<u64> {
    let tok = rest.split_whitespace().next()?;
    if tok.eq_ignore_ascii_case("unlimited") {
        None
    } else {
        tok.parse::<u64>().ok()
    }
}

fn probe_cgroup_v2_dir() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let text = fs::read_to_string("/proc/self/cgroup").ok()?;
        for line in text.lines() {
            // cgroup v2 unified hierarchy has format `0::<path>`
            if let Some(rel) = line.strip_prefix("0::") {
                let trimmed = rel.trim().trim_start_matches('/');
                let base = Path::new("/sys/fs/cgroup");
                return Some(if trimmed.is_empty() {
                    base.to_path_buf()
                } else {
                    base.join(trimmed)
                });
            }
        }
    }
    None
}

/// Probes effective cgroup memory limit by walking from the process's cgroup up to `/sys/fs/cgroup`
/// taking the tightest finite `memory.max` or `memory.high` (systemd `MemoryHigh=` / `MemoryMax=`),
/// with cgroup v1 fallback.
fn probe_cgroup_memory_limit() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut tightest: Option<u64> = None;
        if let Some(mut dir) = probe_cgroup_v2_dir() {
            let root = Path::new("/sys/fs/cgroup");
            loop {
                for file in ["memory.max", "memory.high"] {
                    if let Ok(raw) = fs::read_to_string(dir.join(file)) {
                        if let Some(val) = parse_cgroup_u64(&raw) {
                            tightest = Some(tightest.map_or(val, |cur| cur.min(val)));
                        }
                    }
                }
                if dir == root {
                    break;
                }
                match dir.parent() {
                    Some(p) if p.starts_with(root) => dir = p.to_path_buf(),
                    _ => break,
                }
            }
        }
        if tightest.is_some() {
            return tightest;
        }
        // cgroup v1 fallback
        if let Ok(raw) = fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
            if let Some(val) = parse_cgroup_u64(&raw) {
                // Ignore kernel sentinel values (~2^63).
                if val < (1u64 << 60) {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn probe_cgroup_memory_current() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        if let Some(dir) = probe_cgroup_v2_dir() {
            if let Ok(raw) = fs::read_to_string(dir.join("memory.current")) {
                return parse_cgroup_u64(&raw);
            }
        }
        if let Ok(raw) = fs::read_to_string("/sys/fs/cgroup/memory/memory.usage_in_bytes") {
            return parse_cgroup_u64(&raw);
        }
    }
    None
}

fn probe_cgroup_cpu_quota() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        if let Some(mut dir) = probe_cgroup_v2_dir() {
            let root = Path::new("/sys/fs/cgroup");
            let mut tightest: Option<usize> = None;
            loop {
                if let Ok(raw) = fs::read_to_string(dir.join("cpu.max")) {
                    let mut parts = raw.split_whitespace();
                    if let (Some(q_str), Some(p_str)) = (parts.next(), parts.next()) {
                        if let (Ok(q), Ok(p)) = (q_str.parse::<u64>(), p_str.parse::<u64>()) {
                            if q > 0 && p > 0 {
                                let cpus = q.div_ceil(p).max(1) as usize;
                                tightest = Some(tightest.map_or(cpus, |cur| cur.min(cpus)));
                            }
                        }
                    }
                }
                if dir == root {
                    break;
                }
                match dir.parent() {
                    Some(p) if p.starts_with(root) => dir = p.to_path_buf(),
                    _ => break,
                }
            }
            if tightest.is_some() {
                return tightest;
            }
        }
        // cgroup v1 fallback
        let q = fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok());
        let p = fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok());
        if let (Some(q), Some(p)) = (q, p) {
            if q > 0 && p > 0 {
                return Some(((q + p - 1) / p).max(1) as usize);
            }
        }
    }
    None
}

fn probe_storage_class(path: &Path) -> StorageClass {
    #[cfg(target_os = "linux")]
    {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
            return StorageClass::Unknown;
        };
        let mut best_len = 0usize;
        let mut best_fs = String::new();
        let mut best_src = String::new();
        for line in mountinfo.lines() {
            let Some((left, right)) = line.split_once(" - ") else {
                continue;
            };
            let left_parts: Vec<&str> = left.split_whitespace().collect();
            let right_parts: Vec<&str> = right.split_whitespace().collect();
            if left_parts.len() < 5 || right_parts.len() < 2 {
                continue;
            }
            let mp = left_parts[4];
            if canonical.starts_with(mp) && mp.len() >= best_len {
                best_len = mp.len();
                best_fs = right_parts[0].to_string();
                best_src = right_parts[1].to_string();
            }
        }
        if best_fs == "tmpfs" || best_fs == "ramfs" {
            return StorageClass::Tmpfs;
        }
        if matches!(
            best_fs.as_str(),
            "nfs" | "nfs4" | "cifs" | "smb3" | "fuse.sshfs" | "9p"
        ) {
            return StorageClass::NetworkFs;
        }
        if let Some(dev_name) = best_src.strip_prefix("/dev/") {
            let base = strip_partition_suffix(dev_name);
            if base.starts_with("nvme") {
                return StorageClass::Nvme;
            }
            if base.starts_with("mmcblk") {
                return StorageClass::FlashSd;
            }
            let rot_path = format!("/sys/block/{base}/queue/rotational");
            if let Ok(rot) = fs::read_to_string(rot_path) {
                return match rot.trim() {
                    "0" => StorageClass::Ssd,
                    "1" => StorageClass::Hdd,
                    _ => StorageClass::Unknown,
                };
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
    StorageClass::Unknown
}

#[cfg(target_os = "linux")]
fn strip_partition_suffix(dev: &str) -> &str {
    // e.g. `nvme0n1p2` -> `nvme0n1`, `mmcblk0p2` -> `mmcblk0`, `sda1` -> `sda`, `vda2` -> `vda`
    if dev.starts_with("nvme") || dev.starts_with("mmcblk") {
        if let Some(idx) = dev.rfind('p') {
            if dev[idx + 1..].chars().all(|c| c.is_ascii_digit()) && !dev[idx + 1..].is_empty() {
                return &dev[..idx];
            }
        }
        return dev;
    }
    dev.trim_end_matches(|c: char| c.is_ascii_digit())
}

#[cfg(target_os = "linux")]
fn parse_first_u64(s: &str) -> Option<u64> {
    s.split_whitespace().next()?.parse::<u64>().ok()
}

#[cfg(target_os = "linux")]
fn parse_cgroup_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_resources(
        host_ram_mib: u64,
        cgroup_mib: Option<u64>,
        cpus: usize,
        nofile: u64,
        storage: StorageClass,
    ) -> HostResources {
        let host = host_ram_mib * MIB;
        let cg = cgroup_mib.map(|m| m * MIB);
        let (eff, capped) = match cg {
            Some(c) if c < host => (c, true),
            _ => (host, false),
        };
        HostResources {
            host_ram_bytes: host,
            available_ram_bytes: eff / 2,
            cgroup_ram_limit_bytes: cg,
            effective_ram_bytes: eff,
            cgroup_capped: capped,
            logical_cpus: cpus,
            effective_cpus: cpus,
            rlimit_nofile: nofile,
            rlimit_memlock_bytes: Some(64 * MIB),
            storage_class: storage,
        }
    }

    #[test]
    fn autotune_respects_tight_systemd_cgroup_like_pi() {
        // Simulates 8 GiB Pi 5 constrained by systemd `MemoryHigh=192M` serving 4.3 GiB of DBs.
        let res = synthetic_resources(8192, Some(192), 4, 65536, StorageClass::Nvme);
        let wl = WorkloadSnapshot {
            db_count: 10,
            total_db_bytes: 4300 * MIB,
            largest_db_bytes: 2048 * MIB,
        };
        let cfg = AutoTuneConfig {
            mode: AutoTuneMode::Server,
            ..Default::default()
        };
        let plan = compute_autotune_plan(
            &cfg,
            res,
            wl,
            16_384,
            DurabilityMode::GroupCommit,
            AutoTuneOverrides::default(),
        );
        assert!(plan.resources.cgroup_capped);
        assert!(
            plan.total_budget_mib <= 96,
            "budget={}",
            plan.total_budget_mib
        );
        assert!(plan.rss_hard_limit_bytes < 192 * MIB);
        assert!(!plan.prefer_uring, "multi-DB server prefers lockless posix");
        assert!(plan.max_open_dbs >= 16);
    }

    #[test]
    fn autotune_scales_up_on_large_server_without_320_swizzle_cliff() {
        let res = synthetic_resources(65536, None, 32, 65536, StorageClass::Nvme);
        let wl = WorkloadSnapshot {
            db_count: 40,
            total_db_bytes: 80 * GIB,
            largest_db_bytes: 20 * GIB,
        };
        let cfg = AutoTuneConfig {
            mode: AutoTuneMode::Server,
            ..Default::default()
        };
        let plan = compute_autotune_plan(
            &cfg,
            res,
            wl,
            16_384,
            DurabilityMode::GroupCommit,
            AutoTuneOverrides::default(),
        );
        assert!(plan.buffer_pool_mib >= 10_000);
        assert!(
            plan.swizzled_node_cap > 4096,
            "swizzled cap must scale past legacy 320 cliff: {}",
            plan.swizzled_node_cap
        );
        assert_eq!(plan.max_active_queries, 32);
        assert!(plan.max_connections >= 256);
    }

    #[test]
    fn autotune_does_not_overalloca_tiny_db_on_big_host() {
        let res = synthetic_resources(32768, None, 16, 65536, StorageClass::Nvme);
        let wl = WorkloadSnapshot {
            db_count: 1,
            total_db_bytes: 10 * MIB,
            largest_db_bytes: 10 * MIB,
        };
        let cfg = AutoTuneConfig {
            mode: AutoTuneMode::Server,
            ..Default::default()
        };
        let plan = compute_autotune_plan(
            &cfg,
            res,
            wl,
            16_384,
            DurabilityMode::GroupCommit,
            AutoTuneOverrides::default(),
        );
        assert_eq!(plan.total_budget_mib, 64);
    }

    #[test]
    fn autotune_explicit_overrides_win() {
        let res = synthetic_resources(16384, None, 8, 65536, StorageClass::Ssd);
        let wl = WorkloadSnapshot {
            db_count: 4,
            total_db_bytes: 2 * GIB,
            largest_db_bytes: GIB,
        };
        let cfg = AutoTuneConfig {
            mode: AutoTuneMode::Server,
            ..Default::default()
        };
        let plan = compute_autotune_plan(
            &cfg,
            res,
            wl,
            16_384,
            DurabilityMode::GroupCommit,
            AutoTuneOverrides {
                total_buffer_pool_mib: Some(512),
                max_connections: Some(128),
                work_mem_bytes: Some(8 * MIB as usize),
                ..Default::default()
            },
        );
        assert_eq!(plan.buffer_pool_mib, 512);
        assert_eq!(plan.max_connections, 128);
        assert_eq!(plan.work_mem_bytes, 8 * MIB as usize);
    }

    #[test]
    fn probe_live_host_sanity() {
        let res = HostResources::probe(Some(Path::new(".")));
        assert!(res.effective_ram_bytes >= 64 * MIB);
        assert!(res.effective_cpus >= 1);
        assert!(res.rlimit_nofile >= 64);
    }
}
