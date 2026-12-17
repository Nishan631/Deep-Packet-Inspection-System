#!/usr/bin/env python3
"""Create a deterministic larger PCAP by repeating a valid fixture's records.

This is intentionally not a traffic simulator. It makes a reproducible input
large enough to compare the pipeline configurations documented in the README.
"""

import argparse
from pathlib import Path

GLOBAL_HEADER_SIZE = 24
PACKET_HEADER_SIZE = 16


def read_records(data: bytes) -> list[bytes]:
    if len(data) < GLOBAL_HEADER_SIZE:
        raise ValueError("input is too short to be a classic PCAP")
    offset = GLOBAL_HEADER_SIZE
    records = []
    while offset < len(data):
        if offset + PACKET_HEADER_SIZE > len(data):
            raise ValueError("truncated packet header")
        captured_length = int.from_bytes(data[offset + 8:offset + 12], "little")
        end = offset + PACKET_HEADER_SIZE + captured_length
        if end > len(data):
            raise ValueError("truncated packet data")
        records.append(data[offset:end])
        offset = end
    return records


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="test_dpi.pcap")
    parser.add_argument("--output", default="benchmark_77k.pcap")
    parser.add_argument("--copies", type=int, default=1000)
    args = parser.parse_args()
    if args.copies < 1:
        raise SystemExit("--copies must be positive")

    data = Path(args.input).read_bytes()
    records = read_records(data)
    Path(args.output).write_bytes(data[:GLOBAL_HEADER_SIZE] + b"".join(records * args.copies))
    print(f"Wrote {len(records) * args.copies} packets to {args.output}")


if __name__ == "__main__":
    main()
