# LenaOS Industrial (PLC/HMI flavour)

Part of the main LenaOS build, selected by flag:

    ./build.sh --target pi5 --flavour industrial

Enables kernel feature `industrial`. Default build unchanged.
Unknown flavour rejected.

## Contents
- `protocols.py` — nine industrial protocols, both roles each:
  Modbus/TCP, EtherNet/IP, PROFINET (frame sim), OPC UA (subset),
  CAN/CANopen (sim bus), MQTT/Sparkplug B, HART (sim serial),
  PTP+TSN, EtherCAT (frame sim; real slaves need ESC hardware).
- `demo.py` — CLI demo, `--trace` frame hex, self-test PASS/FAIL.
- `plc.py` — deterministic soft-PLC scan engine, tag DB,
  Structured Text + ladder subsets, TON/CTU/R_TRIG.
- `DESIGN.md` — architecture and hardware path.
- `CONTRACTS.md` — contract clauses for fastRattle/Rattle port.
- Tests: `test_protocols.py` (9), `test_plc.py` (5).

Live demos: https://hipparchus2000.github.io/industrial/ and
https://hipparchus2000.github.io/plc/

## Honest scope
Prototype. Not certified, not safety-rated, no IEC 61131-3 claim.
Frame-simulated where stated. LLM suggests, never drives plant.
Rust kernel port with GUID + Rattle proof is the roadmap; this
Python prototype is the reference behaviour.
