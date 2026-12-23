//! Network drivers
//!
//! VirtIO network device driver implementation.

use crate::println;

pub mod virtio_net;
/// 1.1 wireless: 802.11 frame layer + AR9271/AR7010 USB
/// identification/probe/firmware-load scaffold. Protocol
/// level only — no radio is driven yet (dongle in transit,
/// no QEMU model; see docs/WIRELESS-1.1.md).
pub mod ar9271;
pub mod ieee80211;
/// SMSC LAN9514 USB-Ethernet (Pi 3, Stage 75). aarch64 only:
/// it claims its device from the DWC2 discovery registry.
#[cfg(target_arch = "aarch64")]
pub mod smsc95xx;
/// CDC-ECM USB-Ethernet (Stage 75): the QEMU usb-net path
/// (config 1), verified in raspi3b emulation.
#[cfg(target_arch = "aarch64")]
pub mod cdc_ecm;

/// Initialize network drivers
pub fn init() {
    println!("[net/drivers] Initializing network drivers...");

    // Try to initialize VirtIO net
    virtio_net::init();

    println!("[net/drivers] Network drivers initialized");
}
