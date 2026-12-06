//! netscan: a small, friendly TCP "connect" scanner for networks you own.
//!
//! How it works, in one paragraph:
//!   1. Parse the command line (clap does the heavy lifting).
//!   2. Turn the target (CIDR, single IP, range, or old "a.b.c" prefix) into a
//!      list of IPv4 addresses, and refuse anything outside private / loopback /
//!      link-local / CGNAT space unless `--allow-public` is passed.
//!   3. Build a list of "probes" = every (host, port) pair.
//!   4. Start N worker threads. Each one grabs the next probe index from a
//!      shared atomic counter and tries a TCP connect with a timeout.
//!   5. Retry pass: Wi-Fi and busy routers drop some packets, so for hosts
//!      that proved they're alive we re-try the ports that got no answer,
//!      with a longer timeout. Dead addresses cost nothing extra.
//!   6. Collect results in a shared map, then print a sorted report.
//!
//! Everything uses only the standard library plus `clap` for arguments.

use clap::Parser;
use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Ports scanned when you don't pass `-p`. Common home/office services.
const DEFAULT_PORTS: &[u16] = &[
    21, 22, 23, 53, 80, 135, 139, 161, 443, 445, 515, 554, 631, 1883, 3389, 5000, 5001, 5900, 6668,
    8000, 8080, 8443, 9100,
];

/// Biggest scan allowed without `--yes-big`: a /16 = 65,536 addresses.
const MAX_HOSTS_WITHOUT_YES_BIG: u64 = 65_536;

/// How long we wait for a banner after connecting (when `--banner` is used).
const BANNER_TIMEOUT: Duration = Duration::from_millis(500);

// ---------------------------------------------------------------------------
// Command-line arguments
// ---------------------------------------------------------------------------

/// `#[derive(Parser)]` makes clap generate the argument parser from this
/// struct. Each field becomes an option; the `///` doc comments become the
/// help text you see with `netscan --help`.
#[derive(Parser, Debug)]
#[command(
    name = "netscan",
    version,
    about = "Fast TCP connect scanner for your own (private) networks",
    after_help = "\
TARGET formats:
  10.0.0.0/24        CIDR block
  10.0.0.42          single IP
  10.0.0.10-50       range (last octet), or 10.0.0.10-10.0.1.20
  10.0.0             old style prefix, same as 10.0.0.0/24
  (none)             auto-detect this machine's network and prefix

Only private (10/8, 172.16/12, 192.168/16), loopback (127/8),
link-local (169.254/16) and CGNAT/Tailscale (100.64/10) addresses
are allowed by default. Pass --allow-public to scan other IPv4
targets (a warning is still printed).

Examples:
  netscan                              scan the local network, default ports
  netscan 10.0.0.0/24 -p 22,80,443     scan a /24 for three ports
  netscan 10.0.0.10 -p 1-1024          every port 1-1024 on one host
  netscan 10.0.0.100-150 --all         also show hosts with no open ports
  netscan 10.0.0.0/16 -t 150 -j 512    bigger network, faster settings
  netscan 10.0.0.0/24 -p 22,80,443 --banner   grab service banners"
)]
struct Args {
    /// What to scan (see TARGET formats below). Default: auto-detect.
    target: Option<String>,

    /// Ports to scan: lists and ranges, e.g. "22,80,443" or "1-1024,8080"
    #[arg(short, long)]
    ports: Option<String>,

    /// TCP connect timeout in milliseconds
    #[arg(short, long, default_value_t = 300)]
    timeout: u64,

    /// Number of worker threads
    #[arg(short = 'j', long, default_value_t = 128)]
    threads: usize,

    /// Also list hosts that answered (refused a connection) but have no open ports
    #[arg(long)]
    all: bool,

    /// Try to read a short banner (first line) from each open port
    #[arg(long)]
    banner: bool,

    /// Allow targets larger than a /16 (65,536 addresses)
    #[arg(long)]
    yes_big: bool,

    /// Allow targets outside private, loopback, link-local, and CGNAT space
    #[arg(long)]
    allow_public: bool,

    /// Extra passes over unanswered ports on live hosts (0 = off)
    #[arg(short, long, default_value_t = 1)]
    retries: u32,
}

// ---------------------------------------------------------------------------
// Target parsing: turn a string into an inclusive range of IPv4 addresses
// ---------------------------------------------------------------------------

/// An inclusive range of IPv4 addresses, stored as plain u32 numbers.
/// (An IPv4 address is just a 32-bit number; `u32::from(ip)` converts it.)
#[derive(Debug, Clone, Copy)]
struct Target {
    first: u32,
    last: u32,
}

impl Target {
    /// Build a target from a network address and prefix length (CIDR).
    /// For normal networks we skip the network (.0) and broadcast (.255)
    /// addresses, since nothing answers there. /31 and /32 keep everything.
    fn from_cidr(ip: Ipv4Addr, prefix: u8) -> Result<Target, String> {
        if prefix > 32 {
            return Err(format!("prefix /{prefix} is invalid (must be 0-32)"));
        }
        // Mask with `prefix` leading 1-bits (/0 is special-cased: shifting a u32 by 32 would overflow).
        let mask: u32 = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        let network = u32::from(ip) & mask;
        let broadcast = network | !mask;
        if prefix >= 31 {
            Ok(Target {
                first: network,
                last: broadcast,
            })
        } else {
            Ok(Target {
                first: network + 1,
                last: broadcast - 1,
            })
        }
    }

    /// How many addresses are in the range.
    fn len(&self) -> u64 {
        (self.last as u64) - (self.first as u64) + 1
    }

    /// Nice human description like "10.0.0.1 - 10.0.0.254".
    fn describe(&self) -> String {
        if self.first == self.last {
            Ipv4Addr::from(self.first).to_string()
        } else {
            format!(
                "{} - {}",
                Ipv4Addr::from(self.first),
                Ipv4Addr::from(self.last)
            )
        }
    }
}

/// Parse an IPv4 address with a friendly error message.
fn parse_ip(s: &str) -> Result<Ipv4Addr, String> {
    s.trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("'{s}' is not a valid IPv4 address"))
}

/// Figure out which of the supported formats the user typed.
fn parse_target(s: &str) -> Result<Target, String> {
    let s = s.trim();

    // 1) CIDR: "10.0.0.0/24"
    if let Some((ip, prefix)) = s.split_once('/') {
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("'{prefix}' is not a valid prefix length"))?;
        return Target::from_cidr(parse_ip(ip)?, prefix);
    }

    // 2) Range: "10.0.0.10-50" or "10.0.0.10-10.0.0.50"
    if let Some((start, end)) = s.split_once('-') {
        let start = parse_ip(start)?;
        let end_ip = if end.contains('.') {
            parse_ip(end)?
        } else {
            // Short form: only the last octet was given.
            let last: u8 = end
                .trim()
                .parse()
                .map_err(|_| format!("'{end}' is not a valid last octet (0-255)"))?;
            let o = start.octets();
            Ipv4Addr::new(o[0], o[1], o[2], last)
        };
        let (first, last) = (u32::from(start), u32::from(end_ip));
        if first > last {
            return Err(format!("range start {start} is after range end {end_ip}"));
        }
        return Ok(Target { first, last });
    }

    // 3) Old style 3-octet prefix: "10.0.0" means 10.0.0.0/24
    if s.split('.').count() == 3 {
        return Target::from_cidr(parse_ip(&format!("{s}.0"))?, 24);
    }

    // 4) Single IP
    let ip = parse_ip(s)?;
    Ok(Target {
        first: u32::from(ip),
        last: u32::from(ip),
    })
}

// ---------------------------------------------------------------------------
// Range check: refuse public address space unless --allow-public
// ---------------------------------------------------------------------------

/// Address blocks we scan without --allow-public: (network, prefix length, name).
const ALLOWED_BLOCKS: &[([u8; 4], u8, &str)] = &[
    ([10, 0, 0, 0], 8, "private 10/8"),
    ([172, 16, 0, 0], 12, "private 172.16/12"),
    ([192, 168, 0, 0], 16, "private 192.168/16"),
    ([127, 0, 0, 0], 8, "loopback 127/8"),
    ([169, 254, 0, 0], 16, "link-local 169.254/16"),
    ([100, 64, 0, 0], 10, "CGNAT/Tailscale 100.64/10"),
];

/// True if the *whole* range sits inside one expected block.
/// Because each block is contiguous, checking that the first and last
/// address are in the same block proves every address in between is too.
fn in_expected_space(t: &Target) -> bool {
    ALLOWED_BLOCKS.iter().any(|&(net, prefix, _)| {
        let mask = u32::MAX << (32 - prefix);
        let net = u32::from(Ipv4Addr::from(net));
        t.first & mask == net && t.last & mask == net
    })
}

/// Returns Ok if the range is in expected space, or if `--allow-public` was
/// passed (a warning is still printed). Otherwise returns a refusal error.
fn check_allowed(t: &Target, allow_public: bool) -> Result<(), String> {
    if in_expected_space(t) {
        return Ok(());
    }
    if allow_public {
        eprintln!(
            "netscan: note: {} is outside private/loopback/Tailscale space (public). Only scan networks you're authorized to test.",
            t.describe()
        );
        return Ok(());
    }
    let names: Vec<&str> = ALLOWED_BLOCKS.iter().map(|b| b.2).collect();
    Err(format!(
        "Refusing to scan {}: not entirely inside an allowed range.\n\
         netscan only scans networks you control by default: {}.\n\
         Pass --allow-public if you're authorized to scan this target.",
        t.describe(),
        names.join(", ")
    ))
}

// ---------------------------------------------------------------------------
// Auto-detecting the local network
// ---------------------------------------------------------------------------

/// Find the IPv4 address used for outbound traffic. Connecting a UDP socket
/// sends no packets; the OS just picks the interface it *would* use.
fn local_ipv4() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

/// Look up the prefix length (/24, /23, ...) of `ip` by parsing the output
/// of `ip -4 -o addr`. Lines look like:
///   2: eth0      inet 10.0.0.42/24 brd 10.0.0.255 scope global ...
fn prefix_len_for(ip: Ipv4Addr) -> Option<u8> {
    let out = Command::new("ip")
        .args(["-4", "-o", "addr"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let needle = format!("{ip}/");
    for word in text.split_whitespace() {
        if let Some(rest) = word.strip_prefix(&needle) {
            return rest.parse().ok();
        }
    }
    None
}

/// Auto-detect target: local IP + its real prefix, falling back to /24.
fn auto_target() -> Result<(Target, String), String> {
    let ip = local_ipv4().ok_or("could not detect a local IPv4 address; pass a target")?;
    let (prefix, how) = match prefix_len_for(ip) {
        Some(p) => (p, "from interface"),
        None => (24, "fallback, couldn't read interface"),
    };
    let t = Target::from_cidr(ip, prefix)?;
    Ok((t, format!("auto-detected {ip}/{prefix} ({how})")))
}

// ---------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------

/// Parse "22,80,1000-1010" into a sorted list with no duplicates.
fn parse_ports(s: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let bad = || format!("'{part}' is not a valid port or range (1-65535)");
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.trim().parse().map_err(|_| bad())?;
            let b: u16 = b.trim().parse().map_err(|_| bad())?;
            if a == 0 || a > b {
                return Err(bad());
            }
            ports.extend(a..=b);
        } else {
            let p: u16 = part.parse().map_err(|_| bad())?;
            if p == 0 {
                return Err(bad());
            }
            ports.push(p);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err("no ports given".into());
    }
    Ok(ports)
}

/// Small built-in table of well-known service names.
fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        135 => "msrpc",
        139 => "netbios",
        143 => "imap",
        161 => "snmp",
        443 => "https",
        445 => "smb",
        515 => "lpd",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp",
        993 => "imaps",
        1883 => "mqtt",
        3306 => "mysql",
        3389 => "rdp",
        5000 => "upnp/http",
        5001 => "synology-dsm",
        5432 => "postgres",
        5900 => "vnc",
        6668 => "tuya",
        8000 => "http-alt",
        8080 => "http-proxy",
        8443 => "https-alt",
        8883 => "mqtts",
        9100 => "jetdirect",
        _ => "",
    }
}

// ---------------------------------------------------------------------------
// Probing a single (host, port)
// ---------------------------------------------------------------------------

/// What happened when we tried to connect.
enum Probe {
    Open(Option<String>), // connected; optional banner text
    Refused,              // got a TCP reset: the host is alive, port closed
    NoAnswer,             // timeout / unreachable: we learn nothing
}

fn probe(ip: Ipv4Addr, port: u16, timeout: Duration, want_banner: bool) -> Probe {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => {
            let banner = if want_banner {
                grab_banner(stream, ip, port)
            } else {
                None
            };
            Probe::Open(banner)
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Probe::Refused,
        Err(_) => Probe::NoAnswer,
    }
}

/// Try to read the first line a service sends (ssh, ftp, smtp... talk first).
/// If it stays silent and the port looks like HTTP, send a tiny HEAD request
/// and report the "Server:" header (or the status line) instead.
fn grab_banner(mut stream: TcpStream, ip: Ipv4Addr, port: u16) -> Option<String> {
    stream.set_read_timeout(Some(BANNER_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(BANNER_TIMEOUT)).ok()?;
    let mut buf = [0u8; 512];

    // Step 1: just listen.
    if let Ok(n) = stream.read(&mut buf)
        && n > 0
    {
        return clean_line(&buf[..n]);
    }

    // Step 2: plain-HTTP-ish ports get a polite HEAD request.
    if matches!(port, 80 | 5000 | 8000 | 8080) {
        let req = format!("HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n");
        stream.write_all(req.as_bytes()).ok()?;
        let n = stream.read(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        let server = text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("server:"))
            .map(|l| l.to_string());
        return server.or_else(|| clean_line(&buf[..n]));
    }
    None
}

/// Keep only the first line, printable characters, max 60 chars.
fn clean_line(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let line: String = text
        .lines()
        .next()?
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect();
    let line = line.trim().to_string();
    (!line.is_empty()).then_some(line)
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/// Everything we learned about one host.
#[derive(Default)]
struct HostResult {
    open: Vec<(u16, Option<String>)>, // open ports + banners
    refused: Vec<u16>,                // ports that answered "closed"
    alive: bool,                      // true if anything answered at all
}

/// The results map shared by all threads: host (as u32) -> what we learned.
/// BTreeMap keeps keys sorted, so the report comes out in IP order for free.
type Results = Arc<Mutex<BTreeMap<u32, HostResult>>>;

/// Run `job(i)` for every i in 0..total using `threads` worker threads.
/// Workers pull the next index from a shared atomic counter, so fast
/// workers simply take more jobs (a simple, lock-free work queue).
/// `done` is bumped after each job so the progress display can read it.
fn run_pool<F>(total: usize, threads: usize, done: &Arc<AtomicUsize>, job: F)
where
    F: Fn(usize) + Send + Sync + 'static,
{
    let job = Arc::new(job);
    let next = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for _ in 0..threads.min(total) {
        let (job, next, done) = (Arc::clone(&job), Arc::clone(&next), Arc::clone(done));
        workers.push(thread::spawn(move || {
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    break;
                }
                job(i);
                done.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    for w in workers {
        w.join().expect("worker thread panicked");
    }
}

/// Record the outcome of one probe in the shared results map.
fn record(results: &Results, host: u32, port: u16, outcome: Probe) {
    // Only lock the map when there's something to record.
    match outcome {
        Probe::Open(banner) => {
            let mut map = results.lock().unwrap();
            let entry = map.entry(host).or_default();
            entry.alive = true;
            entry.open.push((port, banner));
        }
        Probe::Refused => {
            let mut map = results.lock().unwrap();
            let entry = map.entry(host).or_default();
            entry.alive = true;
            entry.refused.push(port);
        }
        Probe::NoAnswer => {}
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn main() -> ExitCode {
    let args = Args::parse();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("netscan: {msg}");
            ExitCode::from(2)
        }
    }
}

/// The real program. Returning `Result` lets us use `?` for errors.
fn run(args: Args) -> Result<(), String> {
    // --- 1. Work out what to scan -----------------------------------------
    let (target, note) = match &args.target {
        Some(t) => (parse_target(t)?, String::new()),
        None => auto_target()?,
    };
    check_allowed(&target, args.allow_public)?;
    if target.len() > MAX_HOSTS_WITHOUT_YES_BIG && !args.yes_big {
        return Err(format!(
            "Refusing to scan {} addresses ({}): larger than a /16.\n\
             Pass --yes-big if you really mean it.",
            target.len(),
            target.describe()
        ));
    }
    let ports = match &args.ports {
        Some(p) => parse_ports(p)?,
        None => DEFAULT_PORTS.to_vec(),
    };
    if args.threads == 0 || args.timeout == 0 {
        return Err("--threads and --timeout must be greater than 0".into());
    }

    // --- 2. Build the list of probes ---------------------------------------
    // We don't store every (host, port) pair; probe number i maps to
    //   port = ports[i / n_hosts],  host = first + i % n_hosts
    // so the queue is just one number shared by all threads. Going
    // port-by-port across all hosts (instead of host-by-host) spreads the
    // load, so no single device gets hammered with dozens of SYNs at once.
    let n_hosts = target.len() as usize;
    let total = n_hosts * ports.len();
    let timeout = Duration::from_millis(args.timeout);

    if !note.is_empty() {
        println!("{note}");
    }
    println!(
        "Scanning {} ({} host{}) on {} port{}, timeout {} ms, {} threads...",
        target.describe(),
        n_hosts,
        if n_hosts == 1 { "" } else { "s" },
        ports.len(),
        if ports.len() == 1 { "" } else { "s" },
        args.timeout,
        args.threads.min(total)
    );

    // --- 3. Shared state between threads ----------------------------------
    // Arc = shared ownership across threads. Atomics can be updated without
    // a lock; the results map needs a Mutex because many threads insert.
    let done = Arc::new(AtomicUsize::new(0)); // probes finished (for progress)
    let results: Results = Arc::new(Mutex::new(BTreeMap::new()));
    let ports = Arc::new(ports);
    let start = Instant::now();

    // --- 4. Optional progress display (only when stderr is a terminal) ----
    let finished = Arc::new(AtomicBool::new(false));
    let progress = std::io::stderr().is_terminal().then(|| {
        let (done, finished) = (Arc::clone(&done), Arc::clone(&finished));
        thread::spawn(move || {
            while !finished.load(Ordering::Relaxed) {
                let d = done.load(Ordering::Relaxed);
                eprint!("\r  {d}/{total} probes ({}%)   ", d * 100 / total.max(1));
                thread::sleep(Duration::from_millis(200));
            }
            eprint!("\r{:50}\r", ""); // wipe the progress line
        })
    });

    // --- 5a. Main pass ------------------------------------------------------
    {
        let (results, ports) = (Arc::clone(&results), Arc::clone(&ports));
        let (first, want_banner) = (target.first, args.banner);
        run_pool(total, args.threads, &done, move |i| {
            let host = first + (i % n_hosts) as u32;
            let port = ports[i / n_hosts];
            let outcome = probe(Ipv4Addr::from(host), port, timeout, want_banner);
            record(&results, host, port, outcome);
        });
    }

    // --- 5b. Retry pass(es) on live hosts --------------------------------
    // Any port on a live host that neither connected nor refused probably
    // lost a packet. Try those again with double the timeout.
    let mut retried = 0;
    for _ in 0..args.retries {
        let jobs: Vec<(u32, u16)> = {
            let map = results.lock().unwrap();
            map.iter()
                .filter(|(_, r)| r.alive)
                .flat_map(|(&host, r)| {
                    ports
                        .iter()
                        .filter(|p| !r.refused.contains(p) && !r.open.iter().any(|(o, _)| o == *p))
                        .map(move |&p| (host, p))
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        if jobs.is_empty() {
            break;
        }
        retried += jobs.len();
        let jobs = Arc::new(jobs);
        let results = Arc::clone(&results);
        let want_banner = args.banner;
        run_pool(jobs.len(), args.threads, &Arc::new(AtomicUsize::new(0)), {
            let jobs = Arc::clone(&jobs);
            move |i| {
                let (host, port) = jobs[i];
                let outcome = probe(Ipv4Addr::from(host), port, timeout * 2, want_banner);
                record(&results, host, port, outcome);
            }
        });
    }

    finished.store(true, Ordering::Relaxed);
    if let Some(p) = progress {
        let _ = p.join();
    }
    let elapsed = start.elapsed();

    // --- 6. Report -----------------------------------------------------------
    let results = results.lock().unwrap();
    let mut shown = 0;
    println!();
    for (&host, r) in results.iter() {
        if r.open.is_empty() && !args.all {
            continue;
        }
        shown += 1;
        let ip = Ipv4Addr::from(host);
        if r.open.is_empty() {
            println!("{ip:<15}  (alive, no open ports scanned)");
            continue;
        }
        println!("{ip}");
        let mut open = r.open.clone();
        open.sort_by_key(|(p, _)| *p);
        for (port, banner) in open {
            let name = service_name(port);
            match banner {
                Some(b) => println!("    {port:>5}/tcp  {name:<13} {b}"),
                None => println!("    {port:>5}/tcp  {name}"),
            }
        }
    }

    let alive = results.values().filter(|r| r.alive).count();
    let with_open = results.values().filter(|r| !r.open.is_empty()).count();
    println!(
        "\nDone: {with_open} host(s) with open ports, {alive} host(s) responding, \
         {shown} shown; {n_hosts} address(es) x {} port(s) = {total} probes \
         (+{retried} retries) in {:.1}s.",
        ports.len(),
        elapsed.as_secs_f64()
    );
    if !args.all {
        println!("(Use --all to also list hosts that responded but had no open ports.)");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Target {
        parse_target(s).unwrap_or_else(|e| panic!("parse {s}: {e}"))
    }

    #[test]
    fn private_ranges_allowed() {
        for s in [
            "10.0.0.1",
            "10.0.0.0/24",
            "10.255.255.1",
            "172.16.0.1",
            "172.16.0.0/16",
            "172.31.255.1",
            "192.168.0.1",
            "192.168.0.0/24",
            "169.254.1.1",
            "100.64.0.1",
            "100.64.0.0/24",
        ] {
            let t = cidr(s);
            assert!(in_expected_space(&t), "{s} should be expected space");
            assert!(
                check_allowed(&t, false).is_ok(),
                "{s} should be allowed without --allow-public"
            );
        }
    }

    #[test]
    fn loopback_allowed() {
        for s in ["127.0.0.1", "127.0.0.0/8", "127.255.255.255"] {
            let t = cidr(s);
            assert!(in_expected_space(&t), "{s} should be expected space");
            assert!(
                check_allowed(&t, false).is_ok(),
                "{s} should be allowed without --allow-public"
            );
        }
    }

    #[test]
    fn public_refused_without_flag() {
        for s in ["8.8.8.8", "1.1.1.1", "8.8.8.0/24"] {
            let t = cidr(s);
            assert!(!in_expected_space(&t), "{s} should not be expected space");
            let err = check_allowed(&t, false).expect_err("{s} should be refused");
            assert!(
                err.contains("Refusing to scan"),
                "error for {s} should refuse, got: {err}"
            );
            assert!(
                err.contains("--allow-public"),
                "error for {s} should mention --allow-public, got: {err}"
            );
        }
    }

    #[test]
    fn public_allowed_with_flag() {
        for s in ["8.8.8.8", "1.1.1.1", "8.8.8.0/24"] {
            let t = cidr(s);
            assert!(!in_expected_space(&t), "{s} should not be expected space");
            assert!(
                check_allowed(&t, true).is_ok(),
                "{s} should be allowed with --allow-public"
            );
        }
    }
}
