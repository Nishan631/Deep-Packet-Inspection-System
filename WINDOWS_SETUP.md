# Windows build and run

The canonical executable is the modular `dpi_engine` target defined in
`CMakeLists.txt`.

## Prerequisites

- CMake 3.16 or later
- Visual Studio 2022 with **Desktop development with C++**, or a C++17-capable
  MinGW-w64 toolchain
- Python 3 to regenerate the synthetic fixture

## Build with Visual Studio Developer PowerShell

From the project root:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_CXX_COMPILER=C:\msys64\mingw64\bin\g++.exe
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

If you use the Visual Studio generator, omit `-G Ninja` and the compiler path;
run the commands from a Visual Studio Developer PowerShell instead.

## Run

```powershell
python generate_test_pcap.py
.\build\Release\dpi_engine.exe test_dpi.pcap filtered.pcap `
  --block-app YouTube --block-ip 192.168.1.50
```

The deterministic fixture should report 77 input packets, 71 forwarded, and
6 dropped. Open `filtered.pcap` in Wireshark to inspect the allowed records.

## Optional MinGW manual verification

If CMake is not yet installed, this direct command builds the same canonical
source set. Prefer CMake for normal development and for running the test
target.

```powershell
g++ -std=c++17 -O2 -pthread -Iinclude `
  src/main_dpi.cpp src/dpi_engine.cpp src/fast_path.cpp src/load_balancer.cpp `
  src/connection_tracker.cpp src/rule_manager.cpp src/sni_extractor.cpp `
  src/types.cpp src/pcap_reader.cpp src/packet_parser.cpp -o dpi_engine.exe
```

## Notes

- This is an offline classic-PCAP analyzer/filter, not a live firewall.
- Use only captures you are authorized to inspect.
- See [README.md](README.md) for scope, benchmark methodology, limitations,
  and the interview-level architecture explanation.
