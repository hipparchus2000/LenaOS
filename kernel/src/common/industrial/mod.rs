//! LenaOS Industrial flavour: soft-PLC scan engine, industrial
//! protocol codecs, HMI runtime. Selected by --flavour industrial
//! (kernel feature `industrial`); default build unchanged.
//! GUID 9ee0ecca-441b-43f2-9ccf-e3be6c27aeb5 (industrial)
//! Status: Rust in-kernel, UNPROVED until Rattle port; not certified,
//! not safety-rated. Deterministic scan engine is sole output writer.

pub mod plc;
pub mod protocols;
pub mod hmi;
