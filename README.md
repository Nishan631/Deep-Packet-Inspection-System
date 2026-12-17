# Offline PCAP DPI Prototype

A C++17 offline packet-processing prototype for classic Ethernet PCAP files.
It parses IPv4 TCP/UDP packets, keeps stateful bidirectional flows, extracts
TLS ClientHello SNI, HTTP `Host`, and DNS query names, applies filtering rules,
and writes allowed packets to a filtered PCAP. It is designed as a focused
systems/networking project: the pipeline is concurrent, testable, and small
enough to explain in an interview.

> This tool analyzes stored PCAP files. It does not capture live traffic,
> forward traffic on a network, decrypt TLS, or claim to be a production
> firewall.

## Scope

- Classic Ethernet PCAP input (not PCAPNG)
- IPv4 TCP and UDP packet parsing
- Normalized five-tuple flow tracking: both directions map to one connection
- TLS ClientHello SNI extraction when the complete ClientHello is in one TCP packet
- HTTP `Host` and DNS query-name extraction
- Rules for source IP, destination port, domain/subdomain, and application
- Allowed packets written to a separate PCAP
- Configurable load balancer and fast-path worker counts
- End-of-run text report with packet, rule, worker, and classification stats

## Architecture

```mermaid
flowchart TD
    R["PCAP Reader (PcapReader + PacketParser)"] -->|"Normalized 5-tuple hash"| LBQ["Bounded LB Queues (LB0, LB1)"]
    LBQ --> LB["Load Balancer Threads"]
    LB -->|"Flow-affine dispatch"| FPQ["Bounded Fast-Path Queues (FP0-FP3)"]
    FPQ --> FP["Fast-Path Workers (Flow Table + SNI / HTTP / DNS + Rules)"]
    FP -->|"Allowed packets"| OQ["Bounded Output Queue"]
    FP -->|"Matched block rule"| DROP["Dropped"]
    OQ --> W["Single PCAP Writer (filtered.pcap)"]
```

The load-balancer stage is intentionally retained. It owns a subset of
fast-path workers and routes each normalized flow to exactly one worker. That
means each worker can keep its own flow table without a shared per-packet lock.
The routing uses a global worker index first, then converts it to an LB/local
worker pair; this avoids modulo aliasing that can leave workers idle.

Shutdown is explicit rather than time-based: reader input closes, load
balancers drain and close their worker queues, workers drain, then the writer
drains. No `sleep_for` delay is used to guess whether work completed.

## Build

Prerequisites: CMake 3.16+, a C++17 compiler, and Python 3 for fixture
generation. CMake builds the actual modular DPI executable and test suite.

With the Ninja generator, use a C++ compiler that is already on `PATH`, or
configure CMake with its absolute path. For example, on an MSYS2 MinGW-w64
installation:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_CXX_COMPILER=C:\msys64\mingw64\bin\g++.exe
```

```bash
cmake -S . -B build
cmake --build build --config Release
```

Run one of these paths:

```bash
# Linux/macOS or single-config generator
./build/dpi_engine test_dpi.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50

# Windows Visual Studio multi-config generator
.\build\Release\dpi_engine.exe test_dpi.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
```

Generate the deterministic fixture again when required:

```bash
python generate_test_pcap.py
```

## Example result

The deterministic fixture has 77 IPv4 TCP/UDP packets. This verified command:

```bash
dpi_engine test_dpi.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
```

produced:

| Metric | Measured result |
| --- | ---: |
| Packets processed | 77 |
| Forwarded | 71 |
| Dropped | 6 |
| Active flow entries | 27 |
| Worker configuration | 2 LBs × 2 fast-path workers |

The six drops are one YouTube ClientHello packet and five packets from
`192.168.1.50`. See [the fixture notes](samples/README.md) for its contents.

### Before / After (`test_dpi.pcap` vs `filtered.pcap`)

| Capture | Total packets | YouTube TLS ClientHello | `192.168.1.50` packets | Allowed traffic |
| --- | ---: | ---: | ---: | ---: |
| `test_dpi.pcap` (before) | 77 | 1 | 5 | 71 |
| `filtered.pcap` (after) | 71 | 0 (dropped) | 0 (dropped) | 71 |

**Before (`test_dpi.pcap` — 77 packets, packet #8 is `Client Hello (SNI=www.youtube.com)`):**

![Wireshark before filtering](docs/images/wireshark_before.png)

**After (`filtered.pcap` — 71 packets, YouTube `Client Hello` and `192.168.1.50` packets removed):**

![Wireshark after filtering](docs/images/wireshark_after.png)

Useful options:

```text
--block-ip <IPv4>
--block-app <application>
--block-domain <domain-or-*.domain>
--block-port <destination-port>
--rules <rules-file>
--lbs <count>
--fps <workers-per-lb>
--verbose
```

Plain-domain rules are case-insensitive and suffix-aware: `youtube.com`
matches `youtube.com` and `www.youtube.com`, not `notyoutube.com`.

## Tests

The repository uses a small dependency-free C++ test executable registered
with CTest:

```bash
ctest --test-dir build --output-on-failure
```

It covers 16 checks, including valid TCP/UDP parsing, malformed packet
rejection, TLS SNI/HTTP/DNS extraction, correct domain matching, prevention of
the prior `netflix.com` → Twitter/X false positive, bidirectional flow
ownership, dispatch coverage, and the deterministic end-to-end filter result.

## Benchmarking

Create the reproducible 77,000-packet synthetic workload:

```bash
python scripts/generate_benchmark_pcap.py --copies 1000
```

Then run the same executable with 1, 2, and 4 fast-path workers:

```bash
dpi_engine benchmark_77k.pcap benchmark_1fp.pcap --lbs 1 --fps 1
dpi_engine benchmark_77k.pcap benchmark_2fp.pcap --lbs 2 --fps 1
dpi_engine benchmark_77k.pcap benchmark_4fp.pcap --lbs 2 --fps 2
```

Record elapsed wall-clock time, machine/OS/compiler, packet count, and
packets/sec before publishing results. This avoids presenting unrepeatable
numbers as performance claims. The architecture report also shows packets
received/dispatched and packets processed by each worker, so the benchmark can
verify that all workers are used.

### Baseline measurement

The following was measured locally on Windows with MinGW-w64 GCC 14.2.0 and
16 logical processors. It uses the generated 77,000-packet, 6.97 MB fixture,
Release-style `-O2` compilation, no blocking rules, and includes PCAP output
writing:

| Configuration | Elapsed | Throughput |
| --- | ---: | ---: |
| 1 LB × 1 fast-path worker | 324.58 ms | 237,233 packets/s |
| 2 LBs × 1 fast-path worker | 353.26 ms | 217,971 packets/s |
| 2 LBs × 2 fast-path workers | 401.65 ms | 191,710 packets/s |

This fixture is small and output-write-heavy, so extra threads do not improve
throughput on this machine. That result is useful: the load-balancer layer is
functionally validated for worker distribution, but it is not presented as a
universal performance win. Re-run the commands above on a larger or more
inspection-heavy ethically sourced capture before making broader claims.

## Limitations and next steps

- IPv4 Ethernet classic PCAP only; no IPv6, VLAN, or PCAPNG
- No TCP stream reassembly; fragmented ClientHello/HTTP/DNS metadata may not be classified
- QUIC/HTTP/3 and ECH are not supported
- Classification is metadata/signature based, not payload decryption or IDS malware detection
- This is offline analysis/filtering, not an inline or live enforcement system
- Concurrent workers can write allowed packets in completion order, so filtered PCAP record order is not guaranteed to match capture order

Natural next steps are PCAPNG/IPv6 support, TCP reassembly, QUIC/HTTP/3 and ECH support, Live enforcement system, fuzzing, sanitizers.

## Public-capture validation

The repository intentionally contains only synthetic traffic. For an additional documented public input, use a classic-libpcap (`.pcap` or `.cap`) file from the [Wireshark Sample Captures collection](https://wiki.wireshark.org/SampleCaptures).
Review the capture's protocol and license information before downloading it;
PCAPNG, IPv6, VLAN-tagged, and non-Ethernet captures are outside this
prototype's current scope.

Verified locally against Wireshark's `http.cap` sample (not committed to the repo):

- **File**: `http.cap` (25,803 bytes, Ethernet classic PCAP v2.4)
- **Source**: `https://wiki.wireshark.org/uploads/27707187aeb30df68e70c8fb9d614981/http.cap`
- **SHA-256**: `25A72BDF10339F2C29916920C8B9501D294923108DE8F29B19ABA7CC001AB60D`
- **Observed result** (`dpi_engine http.cap http_filtered.pcap` with no blocking rules):
  `43` packets processed (`41` TCP, `2` UDP), `43` forwarded, `0` dropped, `3` active flows (`3/3` classified: `1` DNS, `2` HTTP flows with extracted `Host` headers).

## Repository layout

- `src/main_dpi.cpp` and the modular `src/*.cpp` components are the canonical build.
- `tests/test_main.cpp` is the dependency-free correctness suite.
- `generate_test_pcap.py` produces the deterministic 77-packet fixture.
- `scripts/generate_benchmark_pcap.py` creates the untracked benchmark workload.
- `.github/workflows/ci.yml` runs CMake build, CTest, and CLI smoke tests on Ubuntu and Windows.

## Interview summary

“I built a multithreaded C++ offline PCAP DPI prototype. Packets are parsed
into five-tuples, a normalized hash assigns each bidirectional flow to one
worker, and that worker tracks connection state, extracts SNI/HTTP/DNS
metadata, applies policy rules, and sends allowed packets to a single PCAP
writer. I used bounded queues and close-and-drain shutdown so no packets are
lost because of arbitrary sleeps.”
