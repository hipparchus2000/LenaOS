# Industrial contracts (for fastRattle / Rattle port)

Component: industrial (PLC/HMI flavour). Status: UNPROVED prototype.

- scan: requires inputs read before execute; ensures outputs
  written after execute; watchdog trips on scan overrun.
- tag_db: requires tag exists for write; ensures quality flag
  set on stale/bad value; no silent type coercion.
- modbus: requires function code in {1,3,5,6}; ensures write
  readback equals written value; exception on bad address.
- ethercat/profinet: frame simulation only; ensures no claim
  of hardware conformance.
- opcua: subset, SecurityMode None; ensures no security claim.
- ptp: ensures offset/delay computed from four timestamps;
  software timestamps labelled, no hardware claim.
- safety: ensures LLM output never writes outputs directly;
  deterministic scan engine is sole output writer.
