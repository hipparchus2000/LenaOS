# LenaOS Industrial — PLC/HMI flavour

Part of the main LenaOS build, selected by flag — not a fork.

    ./build.sh --target pi5 --flavour industrial
    # enables kernel cargo feature `industrial`; default build unchanged

## Why
Proof matters most where failure costs money. LenaOS brings 124/124 proved
components (1.02 census), the fastRattle second gate, almost no library bloat
and airgapped-by-design operation to plant networks. Reference hardware:
Tang Mega 138K master/controller, Tang Nano 9K slave device, Pi for
evaluation, F64 when silicon lands.

## Components (prototype, this directory)
- `plc.py` — soft-PLC scan engine: fixed-period scan (read inputs →
  execute → write outputs), watchdog, scan-time statistics.
- Tag database: name, type (BOOL/INT/REAL), I/O direction, address, quality.
- Structured Text subset: assignment, IF/ELSIF/ELSE, AND/OR/NOT,
  comparisons, arithmetic. Compiled once to AST, executed per scan.
- Ladder subset: series/parallel contacts, normally-closed, coils, seal-in.
- Function blocks: TON on-delay, CTU counter, R_TRIG edge.
- HMI runtime: single-file screens bound to tags (web demo mirrors plc.py
  scan semantics exactly); LenaOffice-style apps for trends/alarms/recipes.
- Protocols (../industrial-protocols + showcase /industrial/): Modbus/TCP,
  EtherNet/IP, PROFINET, OPC UA, CAN/CANopen, MQTT/Sparkplug B, HART,
  PTP+TSN, EtherCAT — master and slave each, frame traces.

## Safety / honesty
NOT certified. NOT safety-rated. No IEC 61131-3 claim. Frame-level
simulation where stated; EtherCAT/PROFINET/TSN need specific MAC hardware.
The LLM suggests; it never drives the plant. Hard interlocks stay
deterministic in the scan; advisory layer above, same rule as
BuildingManager's boiler.

## Roadmap
1. Pi demo: GPIO I/O, Modbus RTU over RS485, HMI on local display.
2. Tang 9K slave + 138K master bench, Wireshark/scope evidence.
3. Rust port of scan engine into kernel `industrial` feature, GUID
   traceability, fastRattle contracts, Rattle proof for scan/tag components.
4. Structured Text compiler to native code; ladder editor in HMI.
5. PTP hardware timestamping numbers; TSN scheduling on F64 Ethernet.

## Demo
- CLI: `python3 plc.py` (tank fill, interlocks, scan stats)
- Tests: `python3 test_plc.py` (5 tests)
- Web HMI: https://hipparchus2000.github.io/plc/
