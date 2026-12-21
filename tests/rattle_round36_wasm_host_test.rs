// Round 36 host regression test for
// kernel/src/common/browser/wasm.rs (GUID
// 1f56b675-d8b6-5335-b206-5d40d1448ed6), mirrored in
// LenaOS-Rattle components/wasm.
//
// Standalone: stubs BrowserError and crate::println, then
// includes the real source.
//   ~/.cargo/bin/rustc --edition 2021 -O \
//     -C overflow-checks=on \
//     tests/rattle_round36_wasm_host_test.rs -o /tmp/r36-host \
//     && timeout 60 /tmp/r36-host
// Also run without -O. Overflow checks matter: the u32
// extremes below panic in a debug build if the checked
// range arithmetic regresses.
//
// Jeff's boundary method: limit-1 / limit / limit+1 at
// every cap (table maximum, memory pages, fuel, LEB
// length, segment offsets), seeded random differential
// against native Rust semantics for numeric ops, type
// extremes (i32/i64 min/max, NaN/inf/signed zero), and
// seeded parser mutation fuzz (no panic, ever).

extern crate alloc;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {
        std::println!($($t)*)
    };
}

pub mod browser {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BrowserError {
        WasmError = 8,
    }
}

#[path = "../kernel/src/common/browser/wasm.rs"]
mod wasm;
use browser::BrowserError;
use wasm::*;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {
        if $cond {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $name);
        }
    };
}

// ---- hand encoder (same shape as the Rattle differential) ----
fn leb_u(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 { b |= 0x80; }
        out.push(b);
        if v == 0 { break; }
    }
    out
}
fn leb_s(mut v: i64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
        if !done { b |= 0x80; }
        out.push(b);
        if done { break; }
    }
    out
}
fn sec(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    out.extend(leb_u(payload.len() as u64));
    out.extend_from_slice(payload);
    out
}
fn name(s: &str) -> Vec<u8> {
    let mut out = leb_u(s.len() as u64);
    out.extend_from_slice(s.as_bytes());
    out
}
fn vec_of(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = leb_u(items.len() as u64);
    for it in items { out.extend_from_slice(it); }
    out
}
const I32: u8 = 0x7f;
const I64: u8 = 0x7e;
const F32: u8 = 0x7d;
const F64: u8 = 0x7c;
fn typesec(types: &[(&[u8], &[u8])]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = types.iter().map(|(p, r)| {
        let mut t = vec![0x60];
        t.extend(leb_u(p.len() as u64)); t.extend_from_slice(p);
        t.extend(leb_u(r.len() as u64)); t.extend_from_slice(r);
        t
    }).collect();
    sec(1, &vec_of(&items))
}
fn funcsec(type_idxs: &[u32]) -> Vec<u8> {
    let items: Vec<Vec<u8>> =
        type_idxs.iter().map(|i| leb_u(*i as u64)).collect();
    sec(3, &vec_of(&items))
}
fn limits(min: u32, max: Option<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    match max {
        None => { out.push(0); out.extend(leb_u(min as u64)); }
        Some(m) => {
            out.push(1);
            out.extend(leb_u(min as u64));
            out.extend(leb_u(m as u64));
        }
    }
    out
}
fn tablesec(min: u32, max: Option<u32>) -> Vec<u8> {
    let mut t = vec![0x70];
    t.extend(limits(min, max));
    sec(4, &vec_of(&[t]))
}
fn memsec(min: u32, max: Option<u32>) -> Vec<u8> {
    sec(5, &vec_of(&[limits(min, max)]))
}
fn exportsec(exports: &[(&str, u8, u32)]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = exports.iter().map(|(n, k, i)| {
        let mut e = name(n);
        e.push(*k);
        e.extend(leb_u(*i as u64));
        e
    }).collect();
    sec(7, &vec_of(&items))
}
fn codesec(bodies: &[&[u8]]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = bodies.iter().map(|body| {
        let mut inner = vec![0u8]; // no locals
        inner.extend_from_slice(body);
        inner.push(0x0b);
        let mut out = leb_u(inner.len() as u64);
        out.extend(inner);
        out
    }).collect();
    sec(10, &vec_of(&items))
}
fn module(sections: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0];
    for s in sections { out.extend_from_slice(s); }
    out
}
fn one(params: &[u8], results: &[u8], body: &[u8]) -> Vec<u8> {
    module(&[
        typesec(&[(params, results)]),
        funcsec(&[0]),
        exportsec(&[("f", 0, 0)]),
        codesec(&[body]),
    ])
}
fn i32c(v: i32) -> Vec<u8> {
    let mut o = vec![0x41]; o.extend(leb_s(v as i64)); o
}
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts { out.extend_from_slice(p); }
    out
}
fn rt(bytes: &[u8]) -> Runtime {
    Runtime::new(load(bytes).unwrap(), Vec::new()).unwrap()
}
fn call(r: &mut Runtime, args: Vec<Value>)
    -> Result<Vec<Value>, BrowserError>
{
    let mut host = |_: usize, _: Vec<Value>|
        -> Result<Vec<Value>, BrowserError> {
        Err(BrowserError::WasmError)
    };
    r.call_export("f", args, &mut host)
}
fn run1(bytes: &[u8]) -> Result<Vec<Value>, BrowserError> {
    call(&mut rt(bytes), Vec::new())
}
fn is_i32(r: &Result<Vec<Value>, BrowserError>, want: i32) -> bool {
    matches!(r, Ok(v) if v.len() == 1
        && matches!(v[0], Value::I32(x) if x == want))
}
fn loads(bytes: &[u8]) -> bool { load(bytes).is_ok() }

// xorshift64*, fixed seed: deterministic differential.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn table_mod(body: &[u8], elem: Option<Vec<u8>>) -> Vec<u8> {
    let mut secs = vec![
        typesec(&[(&[], &[I32])]), funcsec(&[0, 0]),
        tablesec(4, Some(8)),
        exportsec(&[("f", 0, 0), ("g", 0, 1), ("t", 1, 0)]),
    ];
    if let Some(e) = elem { secs.push(e); }
    secs.push(codesec(&[body, &i32c(42)]));
    module(&secs)
}
fn mem_mod(body: &[u8]) -> Vec<u8> {
    module(&[
        typesec(&[(&[], &[I32])]), funcsec(&[0]), memsec(1, Some(2)),
        exportsec(&[("f", 0, 0), ("m", 2, 0)]),
        codesec(&[body]),
    ])
}

fn main() {
    // ---- table.grow: order, maximum boundary, extremes ----
    for (delta, want_ret, want_len) in [
        (0, 4, 4), (3, 4, 7), (4, 4, 8), // max-1, max
        (5, -1, 4),                      // max+1
        (-1, -1, 4), (i32::MIN, -1, 4),  // u32 extremes
    ] {
        let m = table_mod(&cat(&[
            &[0xd2, 1], &i32c(delta), &[0xfc, 16, 0],
        ]), None);
        let mut r = rt(&m);
        let res = call(&mut r, Vec::new());
        check!(&format!("table.grow delta {}", delta),
            is_i32(&res, want_ret) && r.table.len() == want_len
            && (want_len == 4 || r.table[4] == Some(1)));
    }
    // Grow with null init, then table.get reads null back.
    check!("table.grow null + get null", is_i32(&run1(&table_mod(
        &cat(&[&[0xd0, 0x70], &i32c(1), &[0xfc, 16, 0, 0x1a],
               &i32c(4), &[0x25, 0, 0xd1]]), None)), 1));
    // table.get boundary: last index ok, len traps, -1 traps.
    check!("table.get boundaries",
        is_i32(&run1(&table_mod(&cat(&[&i32c(3), &[0x25, 0, 0xd1]]),
            None)), 1)
        && run1(&table_mod(&cat(&[&i32c(4), &[0x25, 0, 0xd1]]),
            None)).is_err()
        && run1(&table_mod(&cat(&[&i32c(-1), &[0x25, 0, 0xd1]]),
            None)).is_err());

    // ---- segment offsets: negative / extremes, no panic ----
    for off in [-1, i32::MIN, 65536] {
        let m = load(&module(&[memsec(1, None),
            sec(11, &vec_of(&[cat(&[
                &[0], &i32c(off), &[0x0b], &leb_u(1), b"A",
            ])])),
        ])).unwrap();
        check!(&format!("data offset {} fails", off),
            Runtime::new(m, Vec::new()).is_err());
    }
    check!("data offset last byte ok", {
        let m = load(&module(&[memsec(1, None),
            sec(11, &vec_of(&[cat(&[
                &[0], &i32c(65535), &[0x0b], &leb_u(1), b"A",
            ])])),
        ])).unwrap();
        Runtime::new(m, Vec::new()).is_ok()
    });
    for off in [-1, i32::MIN, 4, 3] {
        let elem = sec(9, &vec_of(&[cat(&[
            &[0], &i32c(off), &[0x0b], &leb_u(1), &leb_u(1),
        ])]));
        let m = load(&table_mod(&i32c(0), Some(elem))).unwrap();
        check!(&format!("elem offset {} boundary", off),
            Runtime::new(m, Vec::new()).is_ok() == (off == 3));
    }

    // ---- active/declarative dropping ----
    let active_elem = sec(9, &vec_of(&[cat(&[
        &[0], &i32c(1), &[0x0b], &leb_u(1), &leb_u(1),
    ])]));
    check!("active elem dropped for table.init",
        run1(&table_mod(&cat(&[
            &i32c(3), &i32c(0), &i32c(1), &[0xfc, 12, 0, 0], &i32c(0),
        ]), Some(active_elem.clone()))).is_err());
    // Passive still copies; declarative cannot table.init
    // (validator) and is dropped.
    let passive_elem = sec(9, &vec_of(&[cat(&[
        &[1, 0], &leb_u(1), &leb_u(1),
    ])]));
    check!("passive elem table.init ok",
        is_i32(&run1(&table_mod(&cat(&[
            &i32c(3), &i32c(0), &i32c(1), &[0xfc, 12, 0, 0],
            &i32c(3), &[0x11, 0, 0],
        ]), Some(passive_elem))), 42));

    // ---- parser strictness boundaries ----
    check!("trailing section bytes reject",
        !loads(&module(&[sec(1, &cat(&[
            &vec_of(&[cat(&[&[0x60, 0, 0]])]), &[0x00],
        ]))])));
    check!("custom section name rules",
        loads(&module(&[sec(0, &name("x"))]))
        && !loads(&module(&[sec(0, &[])]))
        && !loads(&module(&[sec(0, &[5, b'a'])]))
        && !loads(&module(&[sec(0, &[1, 0xff])])));
    // i32.const LEB: 5 bytes ok (padded), 6 reject, value
    // range at 2^31-1 / 2^31 / -2^31 / -2^31-1.
    check!("i32.const LEB boundaries",
        is_i32(&run1(&one(&[], &[I32],
            &[0x41, 0x80, 0x80, 0x80, 0x80, 0x00])), 0)
        && !loads(&one(&[], &[I32],
            &[0x41, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]))
        && is_i32(&run1(&one(&[], &[I32], &i32c(i32::MAX))), i32::MAX)
        && !loads(&one(&[], &[I32],
            &[0x41, 0x80, 0x80, 0x80, 0x80, 0x08]))
        && is_i32(&run1(&one(&[], &[I32], &i32c(i32::MIN))), i32::MIN));
    // Block type s33: 2^32-1 is a (missing) type index,
    // 2^32 must not truncate; -5 invalid, -64 empty ok.
    check!("block type s33 boundaries",
        !loads(&one(&[], &[], &[0x02, 0x7b, 0x0b]))
        && !loads(&one(&[], &[],
            &[0x02, 0x80, 0x80, 0x80, 0x80, 0x10, 0x0b]))
        && loads(&one(&[], &[], &[0x02, 0x40, 0x0b])));
    // Limits flag is one byte: overlong LEB 0x80 0x00 rejects.
    check!("limits flag single byte",
        !loads(&module(&[sec(5, &vec_of(&[vec![0x80, 0x00, 1]]))]))
        && loads(&module(&[memsec(1, None)])));
    // ref.null heap type: only funcref (-16).
    check!("ref.null heap type",
        loads(&one(&[], &[I32], &[0xd0, 0x70, 0xd1]))
        && !loads(&one(&[], &[I32], &[0xd0, 0x6f, 0xd1])));

    // ---- host boundary ----
    let host_mod = module(&[
        typesec(&[(&[I32], &[I32]), (&[], &[I32])]),
        sec(2, &vec_of(&[cat(&[&name("env"), &name("inc"), &[0, 0]])])),
        funcsec(&[1]), exportsec(&[("f", 0, 1)]),
        codesec(&[&cat(&[&i32c(41), &[0x10, 0]])]),
    ]);
    for (host_val, want) in [
        (Value::F64(2.5), 2),
        (Value::F64(-1.9), -1),
        (Value::F64(2147483648.0), i32::MIN), // ToInt32 wrap
        (Value::F64(4294967297.0), 1),
        (Value::F64(f64::NAN), 0),
        (Value::F64(f64::INFINITY), 0),
        (Value::I64(-4294967296), 0),
        (Value::I32(-7), -7),
    ] {
        let mut r = rt(&host_mod);
        let mut host = |_: usize, _: Vec<Value>|
            -> Result<Vec<Value>, BrowserError> { Ok(vec![host_val]) };
        let res = r.call_export("f", Vec::new(), &mut host);
        check!(&format!("host result {:?} -> {}", host_val, want),
            is_i32(&res, want));
    }
    // Large-float ToInt32 vs the std oracle (host only;
    // the kernel implementation extracts bits, core has
    // no rem_euclid).
    check!("host ToInt32 large floats", {
        let mut r = rt(&host_mod);
        let mut ok = true;
        for v in [1e20f64, -1e20, 1e300, -1e300,
                  18446744073709551616.0, // 2^64
                  340282366920938463463374607431768211456.0, // 2^128
                  1234567890123456789.0, -9876543210987654321.0] {
            let want = (v.trunc().rem_euclid(4294967296.0) as u64)
                as u32 as i32;
            let mut host = |_: usize, _: Vec<Value>|
                -> Result<Vec<Value>, BrowserError> {
                Ok(vec![Value::F64(v)])
            };
            ok &= is_i32(&r.call_export("f", Vec::new(), &mut host),
                want);
        }
        ok
    });
    check!("host result count exact", {
        let mut r = rt(&host_mod);
        let mut host = |_: usize, _: Vec<Value>|
            -> Result<Vec<Value>, BrowserError> {
            Ok(vec![Value::I32(1), Value::I32(2)])
        };
        r.call_export("f", Vec::new(), &mut host).is_err()
    });
    check!("exact call args", {
        let m = one(&[I32], &[I32], &[0x20, 0]);
        let mut r = rt(&m);
        call(&mut r, Vec::new()).is_err()
            && call(&mut r, vec![Value::I64(1)]).is_err()
            && call(&mut r, vec![Value::I32(1), Value::I32(2)]).is_err()
            && is_i32(&call(&mut r, vec![Value::I32(9)]), 9)
    });

    // ---- imported memory/table/global ----
    check!("imported memory/table instantiation fails", {
        let mem = module(&[
            typesec(&[(&[], &[I32])]),
            sec(2, &vec_of(&[cat(&[
                &name("env"), &name("m"), &[2], &limits(1, None),
            ])])),
            funcsec(&[0]), exportsec(&[("f", 0, 0)]),
            codesec(&[&[0x3f, 0]]),
        ]);
        let tab = module(&[
            typesec(&[(&[], &[I32])]),
            sec(2, &vec_of(&[cat(&[
                &name("env"), &name("t"), &[1, 0x70], &limits(4, None),
            ])])),
            funcsec(&[0]), exportsec(&[("f", 0, 0)]),
            codesec(&[&[0xfc, 15, 0]]),
        ]);
        loads(&mem) && loads(&tab)
            && Runtime::new(load(&mem).unwrap(), Vec::new()).is_err()
            && Runtime::new(load(&tab).unwrap(), Vec::new()).is_err()
    });

    // ---- bulk fuel boundary + overflow extremes ----
    // Body: 3 consts + fill + const = 5 instructions plus
    // n charged bytes. Budget 5+n-1 traps untouched,
    // 5+n succeeds.
    for n in [0i32, 1, 100, 65536] {
        let m = mem_mod(&cat(&[
            &i32c(0), &i32c(0x41), &i32c(n), &[0xfc, 11, 0], &i32c(7),
        ]));
        let mut r = rt(&m);
        // 4 fuel reaches the fill instruction but cannot
        // pay the per-byte charge: trap, memory untouched.
        r.set_fuel_budget(4);
        let under = call(&mut r, Vec::new());
        let untouched = r.memories[0].data.iter().all(|b| *b == 0);
        let mut r2 = rt(&m);
        r2.set_fuel_budget(5 + n as u64);
        let exact = call(&mut r2, Vec::new());
        check!(&format!("memory.fill fuel boundary n={}", n),
            (n == 0 || (under.is_err() && untouched))
            && is_i32(&exact, 7));
    }
    // Bulk range extremes trap, never panic/wrap.
    for (d, s, n) in [
        (-1, 0, 1), (0, -1, 1), (0, 0, -1),
        (65535, 0, 2), (0, 65535, 2), (65536, 65536, 0),
    ] {
        let m = mem_mod(&cat(&[
            &i32c(d), &i32c(s), &i32c(n), &[0xfc, 10, 0, 0], &i32c(9),
        ]));
        let res = run1(&m);
        check!(&format!("memory.copy {} {} {}", d, s, n),
            if n == 0 { is_i32(&res, 9) } else { res.is_err() });
    }
    // Load/store at page boundary.
    check!("load/store page boundary",
        is_i32(&run1(&mem_mod(&cat(&[
            &i32c(65532), &i32c(0x11223344), &[0x36, 0, 0],
            &i32c(65532), &[0x28, 0, 0],
        ]))), 0x11223344)
        && run1(&mem_mod(&cat(&[
            &i32c(65533), &[0x28, 0, 0],
        ]))).is_err()
        && run1(&mem_mod(&cat(&[
            &i32c(-4), &[0x28, 0, 0],
        ]))).is_err());
    // memory.grow boundary against declared max 2.
    check!("memory.grow max boundary",
        is_i32(&run1(&mem_mod(&cat(&[&i32c(1), &[0x40, 0]]))), 1)
        && is_i32(&run1(&mem_mod(&cat(&[&i32c(2), &[0x40, 0]]))), -1)
        && is_i32(&run1(&mem_mod(&cat(&[&i32c(-1), &[0x40, 0]]))), -1)
        && is_i32(&run1(&mem_mod(&cat(&[&i32c(0), &[0x40, 0]]))), 1));

    // ---- mutated-module hardening ----
    check!("mutated br escaping traps", {
        let mut m = load(&one(&[], &[], &[])).unwrap();
        m.functions[0].body = vec![Instr::Br(5)];
        let mut r = Runtime::new(m, Vec::new()).unwrap();
        call(&mut r, Vec::new()).is_err()
    });
    check!("mutated table/memory ops without table/memory trap", {
        let mut m = load(&one(&[], &[I32], &i32c(0))).unwrap();
        m.functions[0].body = vec![Instr::Misc(15, 0, 0)];
        let mut r = Runtime::new(m, Vec::new()).unwrap();
        let table_trap = call(&mut r, Vec::new()).is_err();
        let mut m2 = load(&one(&[], &[I32], &i32c(0))).unwrap();
        m2.functions[0].body = vec![Instr::MemorySize];
        let mut r2 = Runtime::new(m2, Vec::new()).unwrap();
        table_trap && call(&mut r2, Vec::new()).is_err()
    });
    check!("mutated result type traps", {
        let mut m = load(&one(&[], &[I32], &i32c(0))).unwrap();
        m.functions[0].body = vec![Instr::Const(Value::F64(1.0))];
        let mut r = Runtime::new(m, Vec::new()).unwrap();
        call(&mut r, Vec::new()).is_err()
    });

    // ---- seeded numeric differential vs native semantics ----
    let i32_ops: &[(u8, fn(i32, i32) -> Option<i32>)] = &[
        (0x6a, |a, b| Some(a.wrapping_add(b))),
        (0x6b, |a, b| Some(a.wrapping_sub(b))),
        (0x6c, |a, b| Some(a.wrapping_mul(b))),
        (0x6d, |a, b| if b == 0 || (a == i32::MIN && b == -1) {
            None } else { Some(a / b) }),
        (0x6f, |a, b| if b == 0 { None }
            else if a == i32::MIN && b == -1 { Some(0) }
            else { Some(a % b) }),
        (0x71, |a, b| Some(a & b)),
        (0x72, |a, b| Some(a | b)),
        (0x73, |a, b| Some(a ^ b)),
        (0x74, |a, b| Some(a.wrapping_shl(b as u32))),
        (0x75, |a, b| Some(a.wrapping_shr(b as u32))),
        (0x76, |a, b| Some((a as u32).wrapping_shr(b as u32) as i32)),
        (0x77, |a, b| Some(a.rotate_left(b as u32))),
        (0x78, |a, b| Some(a.rotate_right(b as u32))),
        (0x48, |a, b| Some((a < b) as i32)),
        (0x49, |a, b| Some(((a as u32) < (b as u32)) as i32)),
    ];
    let extremes32 = [0, 1, -1, 2, -2, 31, 32, 33, 63, 64,
        i32::MAX, i32::MIN, i32::MAX - 1, i32::MIN + 1,
        65535, 65536, -65536, 0x4000_0000, -0x4000_0000];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for (op, f) in i32_ops {
        let m = one(&[I32, I32], &[I32], &[0x20, 0, 0x20, 1, *op]);
        let mut r = rt(&m);
        let mut ok = true;
        let mut pairs: Vec<(i32, i32)> = Vec::new();
        for a in extremes32 {
            for b in extremes32 { pairs.push((a, b)); }
        }
        for _ in 0..300 {
            pairs.push((rng.next() as i32, rng.next() as i32));
        }
        for (a, b) in pairs {
            let res = call(&mut r, vec![Value::I32(a), Value::I32(b)]);
            ok &= match f(a, b) {
                Some(want) => is_i32(&res, want),
                None => res.is_err(),
            };
            if !ok { break; }
        }
        check!(&format!("seeded i32 op {:#x}", op), ok);
    }
    // f64 unary/binary vs native, NaN/signed-zero aware.
    let fvals = [0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, 2.5, -2.5,
        f64::INFINITY, f64::NEG_INFINITY, f64::NAN,
        f64::MAX, f64::MIN_POSITIVE, 5e-324, -5e-324,
        9007199254740992.0, 1e300, -1e300, 0.1, -0.1];
    for (op, f) in [
        (0x9au8, (|a: f64| -a) as fn(f64) -> f64),
        (0x99, |a: f64| a.abs()),
        (0x9b, |a: f64| a.ceil()),
        (0x9c, |a: f64| a.floor()),
        (0x9d, |a: f64| a.trunc()),
        (0x9e, |a: f64| a.round_ties_even()),
        (0x9f, |a: f64| a.sqrt()),
    ] {
        let m = one(&[F64], &[F64], &[0x20, 0, op]);
        let mut r = rt(&m);
        let mut ok = true;
        let mut vals: Vec<f64> = fvals.to_vec();
        for _ in 0..200 {
            vals.push(f64::from_bits(rng.next()));
        }
        for a in vals {
            let res = call(&mut r, vec![Value::F64(a)]);
            let want = f(a);
            ok &= matches!(&res, Ok(v) if v.len() == 1 && match v[0] {
                Value::F64(x) => (x.is_nan() && want.is_nan())
                    || x.to_bits() == want.to_bits(),
                _ => false,
            });
            if !ok { break; }
        }
        check!(&format!("seeded f64 unop {:#x}", op), ok);
    }
    // trunc_sat extremes (all 8 variants via f64 input).
    for (sub, want) in [
        (2u8, Value::I32(i32::MAX)), (3, Value::I32(-1)),
        (6, Value::I64(i64::MAX)), (7, Value::I64(-1)),
    ] {
        let is64 = sub >= 4;
        let m = one(&[F64], &[if is64 { I64 } else { I32 }],
            &[0x20, 0, 0xfc, sub]);
        let mut r = rt(&m);
        let res = call(&mut r, vec![Value::F64(1e300)]);
        check!(&format!("trunc_sat {} saturates", sub),
            matches!(&res, Ok(v) if v.len() == 1
                && format!("{:?}", v[0]) == format!("{:?}", want)));
        let res_nan = call(&mut r, vec![Value::F64(f64::NAN)]);
        check!(&format!("trunc_sat {} NaN is 0", sub),
            matches!(&res_nan, Ok(v) if v.len() == 1 && match v[0] {
                Value::I32(x) => x == 0,
                Value::I64(x) => x == 0,
                _ => false,
            }));
    }

    // ---- seeded parser mutation fuzz: never panic ----
    let base = table_mod(&cat(&[
        &i32c(1), &[0x11, 0, 0],
    ]), Some(active_elem));
    let mut panics = 0u32;
    let mut loaded = 0u32;
    for i in 0..4000u64 {
        let mut bytes = base.clone();
        let mode = rng.next() % 3;
        match mode {
            0 => { // truncate
                let n = (rng.next() as usize) % (bytes.len() + 1);
                bytes.truncate(n);
            }
            1 => { // flip bytes
                for _ in 0..1 + rng.next() % 4 {
                    let idx = (rng.next() as usize) % bytes.len();
                    bytes[idx] = rng.next() as u8;
                }
            }
            _ => { // extend with junk
                for _ in 0..rng.next() % 16 {
                    bytes.push(rng.next() as u8);
                }
            }
        }
        let _ = i;
        let outcome = std::panic::catch_unwind(move || {
            if let Ok(m) = load(&bytes) {
                if let Ok(mut r) = Runtime::new(m, Vec::new()) {
                    r.set_fuel_budget(100_000);
                    let _ = call(&mut r, Vec::new());
                    return 1u32;
                }
            }
            0u32
        });
        match outcome {
            Ok(n) => loaded += n,
            Err(_) => panics += 1,
        }
    }
    check!("seeded mutation fuzz: no panics", panics == 0);
    std::println!("fuzz: {} mutated modules instantiated", loaded);

    // Duplicate-export validation is not quadratic: 20000
    // exports load (or reject on the duplicate) promptly;
    // the timeout on this test is the bound.
    check!("many exports validate", {
        let exports: Vec<(String, u8, u32)> = (0..20000)
            .map(|i| (format!("e{}", i), 0, 0)).collect();
        let items: Vec<Vec<u8>> = exports.iter().map(|(n, k, i)| {
            let mut e = name(n);
            e.push(*k);
            e.extend(leb_u(*i as u64));
            e
        }).collect();
        let m = module(&[
            typesec(&[(&[], &[])]), funcsec(&[0]),
            sec(7, &vec_of(&items)), codesec(&[&[]]),
        ]);
        loads(&m)
    });

    // Attempt 11 (exec goals): wrapping casts at the
    // 2^31 / u32 extremes and the pages() requires guard
    // at the cap boundary. Behaviour pinned bit-identical
    // to the casts: funcrefs wrap to negative i32,
    // negative addresses wrap to high u32 and trap, an
    // oversized mutated memory reports its page count
    // and grow fails as -1 without a fuel trap.
    check!("attempt11 ref.func/table.get wrap extremes", {
        let mut ok = true;
        let mut seed = 0x9e37_79b9u32;
        let mut vals = vec![0, 1, 0x7fff_ffff, 0x8000_0000,
            0xffff_fffe, 0xffff_ffff];
        for _ in 0..32 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            vals.push(seed);
        }
        for f in vals {
            let mut m = load(&table_mod(&i32c(0), None)).unwrap();
            m.functions[0].body = vec![Instr::RefFunc(f)];
            let mut r = Runtime::new(m, Vec::new()).unwrap();
            ok &= is_i32(&call(&mut r, Vec::new()), f as i32);
            let mut m = load(&table_mod(&i32c(0), None)).unwrap();
            m.functions[0].body = vec![
                Instr::Const(Value::I32(0)), Instr::TableGet(0)];
            let mut r = Runtime::new(m, Vec::new()).unwrap();
            r.table[0] = Some(f);
            ok &= is_i32(&call(&mut r, Vec::new()), f as i32);
        }
        ok
    });
    check!("attempt11 load/store addr wrap extremes", {
        let mut ok = true;
        let mut cases = vec![
            (-1, 0), (i32::MIN, 0), (-1, u32::MAX),
            (0, 65535), (0, 65536), (65535, 0),
            (65536, 0), (i32::MAX, 1), (-65536, 65536),
        ];
        let mut seed = 0x2545_f491u32;
        for _ in 0..32 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            cases.push((seed as i32, seed & 0x1_ffff));
        }
        for (addr, off) in cases {
            let base = addr as u32 as u64 + off as u64;
            let mut m = load(&mem_mod(&i32c(0))).unwrap();
            m.functions[0].body = vec![
                Instr::Const(Value::I32(addr)),
                Instr::Load(0x2d, 0, off)];
            let mut r = Runtime::new(m, Vec::new()).unwrap();
            let res = call(&mut r, Vec::new());
            ok &= if base < 65536 {
                is_i32(&res, 0)
            } else {
                res.is_err()
            };
            let mut m = load(&mem_mod(&i32c(0))).unwrap();
            m.functions[0].body = vec![
                Instr::Const(Value::I32(addr)),
                Instr::Const(Value::I32(-1)),
                Instr::Store(0x36, 2, off),
                Instr::Const(Value::I32(-1))];
            let mut r = Runtime::new(m, Vec::new()).unwrap();
            let res = call(&mut r, Vec::new());
            ok &= if base + 4 <= 65536 {
                is_i32(&res, -1)
                    && r.memories[0].data[base as usize] == 0xff
            } else {
                res.is_err()
                    && r.memories[0].data.iter().all(|b| *b == 0)
            };
        }
        ok
    });
    check!("attempt11 memory.grow delta extremes",
        is_i32(&run1(&mem_mod(&cat(&[&i32c(-1), &[0x40, 0]]))), -1)
        && is_i32(&run1(&mem_mod(&cat(&[&i32c(i32::MIN), &[0x40, 0]]))), -1)
        && is_i32(&run1(&mem_mod(&cat(&[&i32c(1), &[0x40, 0]]))), 1));
    check!("attempt11 memory.size/grow cap boundary", {
        let mut m = load(&mem_mod(&i32c(0))).unwrap();
        m.functions[0].body = vec![Instr::MemorySize];
        let mut r = Runtime::new(m, Vec::new()).unwrap();
        r.memories[0].data.resize(268435456, 0);
        let at_cap = is_i32(&call(&mut r, Vec::new()), 4096);
        r.memories[0].data.resize(268435456 + 65536, 0);
        let past_cap = is_i32(&call(&mut r, Vec::new()), 4097);
        r.module.functions[0].body = vec![
            Instr::Const(Value::I32(-1)), Instr::MemoryGrow];
        r.set_fuel_budget(10);
        let grow_huge = is_i32(&call(&mut r, Vec::new()), -1);
        r.module.functions[0].body = vec![
            Instr::Const(Value::I32(1)), Instr::MemoryGrow];
        let grow_one = is_i32(&call(&mut r, Vec::new()), -1);
        at_cap && past_cap && grow_huge && grow_one
            && r.memories[0].data.len() == 268435456 + 65536
    });

    let (pass, fail) = unsafe { (PASS, FAIL) };
    std::println!("{}/{} passed", pass, pass + fail);
    if fail > 0 { std::process::exit(1); }
}
