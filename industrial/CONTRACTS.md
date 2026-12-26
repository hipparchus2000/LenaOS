# Industrial contracts (for fastRattle / Rattle port)

Component: industrial (PLC/HMI flavour).
GUID 9ee0ecca-441b-43f2-9ccf-e3be6c27aeb5
Status: Rust in-kernel (kernel/src/common/industrial/), UNPROVED
until Rattle port + GUID-INDEX entry in LenaOS-Rattle. Host tests
14/14 (plc 5, protocols 9). Not certified, not safety-rated.

Clauses in Rattle syntax (fastRattle parse-checked):

- scan: requires { scan_ms > 0 }
  ensures { scan_count ≡ old(scan_count) + 1 }
  ensures { watchdog_trips >= old(watchdog_trips) }
- tag_db: requires { tag_exists ≡ true }
  ensures { quality ≡ 0 }
  ensures { unknown_tag_write ≡ false }
- modbus: requires { 1 ≤ function_code × function_code ≤ 6 × function_code ≢ 2 × function_code ≢ 4 }
  ensures { write_readback ≡ written_value }
  ensures { bad_address ≡ true → exception_code ≡ 2 }
- ethercat/profinet: frame simulation only;
  ensures { hardware_conformance_claim ≡ false }
- opcua: subset, SecurityMode None;
  ensures { security_claim ≡ false }
- ptp: ensures { offset ≡ ((t2 - t1) - (t4 - t3)) / 2 }
  ensures { delay ≡ ((t2 - t1) + (t4 - t3)) / 2 }
  software timestamps labelled, no hardware claim.
- safety: ensures { llm_writes_outputs ≡ false }
  deterministic scan engine is sole output writer.
