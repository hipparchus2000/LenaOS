# LenaOS Industrial (PLC/HMI flavour)

Part of the main LenaOS build, selected by flag:

    ./build.sh --target pi5 --flavour industrial

Enables kernel feature `industrial`. Default build unchanged.
Unknown flavour rejected.

## Contents
- **Rust in-kernel** (`kernel/src/common/industrial/`, GUID
  9ee0ecca-441b-43f2-9ccf-e3be6c27aeb5): `plc.rs` scan engine +
  Structured Text/ladder/function blocks, `protocols.rs` nine
  protocol frame codecs both roles, `hmi.rs` HMI runtime booting
  instead of the login screen in this flavour. Host tests 14/14.
  UNPROVED until Rattle port. Transport binding (kernel net / raw
  Ethernet / serial) is the next slice; codecs are pure frames.
- `protocols.py` (reference behaviour, never ships on LenaOS) — nine industrial protocols, both roles each:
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
Not certified, not safety-rated, no IEC 61131-3 claim.
Frame-simulated where stated. LLM suggests, never drives plant.
Rust port done; Rattle proof + GUID-INDEX entry owed. Python is
reference behaviour only — there is no Python on LenaOS.
