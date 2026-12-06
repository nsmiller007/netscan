# netscan

A small, fast TCP connect scanner for networks you own, written in Rust.
A NicTek tool: notice what's on the LAN, pick up the useful bits, and
keep the rest of the internet out of scope.

It sweeps a CIDR, a single host, or a range for common ports (or whatever
you pass with `-p`), auto-detects the local network when you omit a target,
and prints a clean report of open ports and optional service banners.

## Safety

Only scan networks you own or are authorized to test.

netscan is built for private networks. By default it only accepts targets
in these ranges:

- RFC 1918 private: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- Loopback: `127.0.0.0/8`
- Link-local: `169.254.0.0/16`
- CGNAT (including typical Tailscale addressing): `100.64.0.0/10`

Anything outside those blocks is refused. If you are authorized to scan a
public target, pass `--allow-public`. A warning is still printed, and you
are reminded to scan only what you're authorized to test.

A second guard refuses anything larger than a `/16` (65,536 addresses)
unless you pass `--yes-big`.

This is not a stealth or exploit tool. It uses ordinary TCP connect
probes (`connect()`), the same kind of check a web browser does.

## Build and install

Requires [Rust](https://www.rust-lang.org/) 1.88 or newer (the 2024
edition, plus if-let chains). A current stable toolchain is recommended.

```sh
git clone https://github.com/nsmiller007/netscan.git
cd netscan
cargo build --release
```

The binary lands at `target/release/netscan`. Copy or symlink it
somewhere on your `PATH` if you want to run it as `netscan`:

```sh
mkdir -p ~/.local/bin
ln -sfn "$(pwd)/target/release/netscan" ~/.local/bin/netscan
```

## Usage

```
netscan [OPTIONS] [TARGET]

  TARGET           10.0.0.0/24 | 10.0.0.42 | 10.0.0.10-50 |
                   10.0.0.10-10.0.1.20 | 10.0.0 (= /24) |
                   omitted = auto-detect local IP + real prefix (fallback /24)
  -p, --ports      lists and ranges, e.g. 22,80,443 or 1-1024,8080
  -t, --timeout    connect timeout in ms (default 300)
  -j, --threads    worker threads (default 128)
  -r, --retries    extra passes over unanswered ports on live hosts (default 1)
      --all        also list hosts that are alive but have no open ports
      --banner     read a short banner (HTTP ports get a HEAD request)
      --yes-big    allow targets larger than a /16
      --allow-public  allow targets outside private/loopback/CGNAT space
                      (a warning is still printed)
  -h, --help       full help with examples
```

Default ports: 21 22 23 53 80 135 139 161 443 445 515 554 631 1883 3389
5000 5001 5900 6668 8000 8080 8443 9100 (all TCP; 161/snmp is usually UDP,
so it rarely shows up here).

Auto-detect of the prefix length uses the Linux `ip` command. On other
systems it still finds a local IPv4 address and falls back to `/24`.

## Examples

```sh
netscan                                  # local network, default ports
netscan 10.0.0.0/24 -p 22,80,443
netscan 10.0.0.10 -p 1-1024              # one host, first 1024 ports
netscan 10.0.0.100-150 --all             # range, include "alive" hosts
netscan 100.64.0.0/24 -p 22 -t 500       # CGNAT / tailnet, ssh only
netscan 10.0.0.0/16 -t 150 -j 512        # bigger network, faster settings
netscan 10.0.0.0/24 -p 22,80,443 --banner
netscan 127.0.0.1 -p 22,80               # loopback is allowed by default
```

## Sample output

Filler data from an example lab network (ExampleNet), not a real scan:

```
Scanning 10.0.0.1 - 10.0.0.254 (254 hosts) on 24 ports, timeout 300 ms, 128 threads...

10.0.0.1
       80/tcp  http
      443/tcp  https
10.0.0.10
       22/tcp  ssh           SSH-2.0-OpenSSH_9.6
       80/tcp  http          Server: nginx/1.24.0
10.0.0.50
      445/tcp  smb
     3389/tcp  rdp

Done: 3 host(s) with open ports, 5 host(s) responding, 3 shown; 254 address(es) x 24 port(s) = 6096 probes (+2 retries) in 4.2s.
(Use --all to also list hosts that responded but had no open ports.)
```

With `--all`, a host that refused a connection but had none of the scanned
ports open is listed as `(alive, no open ports scanned)`.

## How it works

* Every (host, port) pair is a numbered probe. Worker threads pull the next
  number from a shared atomic counter, so no locking is needed to hand out work.
* Probes go port-by-port across all hosts so no single device gets flooded.
* A refused connection (TCP RST) proves a host is alive even with no open ports.
* After the main pass, unanswered ports on *live* hosts are retried with double
  the timeout (Wi-Fi and busy routers drop packets). Dead addresses aren't retried.
* Progress is drawn on stderr only when it's a terminal, so piping output is clean.

## Roadmap

- JSON output for scripts
- Auto-detect prefix length on macOS and Windows
- IPv6 targets

## License

[MIT](LICENSE). Copyright (c) 2026 Nick S. Miller.
