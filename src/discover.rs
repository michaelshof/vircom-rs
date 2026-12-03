//! ZLAN device broadcast search (Manage → Device Manage → Auto Search / Broadcast).
//!
//! Observed in `VirCom_en.exe` `FUN_0042ee90` (@ 0x42ee90) and confirmed live
//! against `172.16.8.55` (evidence/device-reply-172.16.8.55.*):
//! - UDP `SO_BROADCAST` → `255.255.255.255:1092`
//! - 170-byte probe, first word `htons(0x5A4C)` → `"ZL"`
//! - Reply: `"ZL" | 0x01 | 167-byte device record`  (GET = rediscover)
//! - SET (`FUN_0042f320`, Modify Setting): broadcast `"ZL" | 0x02 | 167-byte
//!   record` twice to `:1092` (live-verified: keepalive 18→19→18).
//!
//! Field map of the 167-byte record (offsets from payload start). Network-only:
//! Device Settings dialog embeds this blob at `dialog+0x93e` (`FUN_0041b300`).
//! - `0x00` Dev IP / `0x04` Mask / `0x08` Gateway / `0x0c` Dest IP (list)
//! - `0x10` Local Port BE / `0x12` Dest Port BE
//! - `0x14` Work Mode (0 Server, 1 Client, 2 UDP, 3 UDP Group)
//! - `0x15` Key (10 ASCII) / `0x1f` MAC / `0x25` Baud index / `0x26` Name
//! - `0x30` Parity / `0x31` Max Interval / `0x32` Max Frame BE
//! - `0x36` RS485 idle ms / `0x37` gateway type (0=off) / `0x38` IP Mode
//! - `0x39` Flow / `0x3a` Dest Mode / `0x3b` Data Bits idx / `0x3c` Transfer Protocol
//! - `0x3e` DNS / `0x42` Dest host ASCII / `0x60` Reconnect / `0x61` Keepalive
//! - `0x62` Http Port BE / `0x68` Function-of-device capabilities / `0x69` UDP Group
//! - `0x6e` other flags (still open) / `0x6f` send-param minutes
//! - `0x67` firmware bias byte — UI `V1.%d` with `%d = byte + 0x17f` (`FUN_0041b300`)
//! - `0x71` RS485 multi-host wait units (`display_ms = units<<5`; 0=disabled)
//! - `0x72` bit0 stop bits (0→1, 1→2); UI “restart for no data” = keepalive×5
//!
//! Still open: WiFi / multi-dest (More Advanced), `0x6e` / Function Selection bits.

use anyhow::{Context, Result};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};
use tracing::{debug, info};

/// UI default: "Device Management Port (Def. 1092)" — hardcoded in search asm.
pub const DEVICE_MGMT_PORT: u16 = 1092;

/// Vendor magic `ZL` as used with `htons(0x5A4C)` before sendto.
pub const ZL_MAGIC: [u8; 2] = [0x5A, 0x4C];

/// Probe length from `PUSH 0xAA` before sendto in `FUN_0042ee90`.
pub const SEARCH_PKT_LEN: usize = 0xAA;

/// Device object / `ALL_PARAM` size observed in PE + live reply (167 = 0xA7).
/// Note: some INI comments write "0x167" meaning decimal 167 — do not use hex 0x167.
pub const DEVICE_PARAM_LEN: usize = 167;

/// Search / idle probe command byte (payload after magic usually zeros).
pub const CMD_SEARCH: u8 = 0x00;
/// Device advertisement / get reply.
pub const CMD_REPLY: u8 = 0x01;
/// Modify Setting write-back (`FUN_004383b0` pushes `0x02` into `FUN_0042f320`).
pub const CMD_SET: u8 = 0x02;

/// Device baud index as stored at record `0x25` (before combo remap `FUN_0041a830`).
pub const DEVICE_BAUD_TABLE: [(u8, u32); 16] = [
    (0, 1200),
    (1, 2400),
    (2, 4800),
    (3, 7200),
    (4, 9600),
    (5, 14400),
    (6, 19200),
    (7, 28800),
    (8, 38400),
    (9, 57600),
    (10, 76800),
    (11, 115_200),
    (12, 230_400),
    (13, 460_800),
    (14, 300),
    (15, 600),
];

/// Field patches applied onto a raw 167-byte record before SET.
#[derive(Debug, Clone, Default)]
pub struct RecordPatch {
    pub ip: Option<Ipv4Addr>,
    pub netmask: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub dest_ip: Option<Ipv4Addr>,
    pub local_port: Option<u16>,
    pub dest_port: Option<u16>,
    pub key: Option<String>,
    pub name: Option<String>,
    pub max_interval_ms: Option<u8>,
    pub max_frame_len: Option<u16>,
    pub dns: Option<Ipv4Addr>,
    pub dest_host_ascii: Option<String>,
    pub reconnect_s: Option<u8>,
    pub keepalive_s: Option<u8>,
    pub http_port: Option<u16>,
    pub udp_group: Option<Ipv4Addr>,
    pub work_mode: Option<u8>,
    pub baud: Option<u32>,
    pub parity: Option<u8>,
    pub ip_mode: Option<u8>,
    pub flow: Option<u8>,
    pub dest_mode: Option<u8>,
    pub data_bits: Option<u8>,
    pub transfer_protocol: Option<u8>,
    pub stop_bits: Option<u8>,
    pub rs485_idle_ms: Option<u8>,
    /// More Advanced “Enable RS485 Multi-Host” (`0`/`1`).
    pub rs485_multi_host: Option<u8>,
    /// Maximum wait time of RS485 query (ms, 0..=8191). Enables multi-host when >0.
    pub rs485_wait_ms: Option<u16>,
    /// “Enable RS485 bus conflict detection” (`0`/`1`).
    pub rs485_conflict: Option<u8>,
    /// Modbus Gateway Type combo index (0..=3); see `rs485_gateway_combo_name`.
    pub rs485_gateway: Option<u8>,
    pub send_param_min: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct DeviceRecord {
    pub ip: Option<Ipv4Addr>,
    pub netmask: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    /// Packed Dest IP (Device Manage list).
    pub dest_ip: Option<Ipv4Addr>,
    pub local_port: Option<u16>,
    pub dest_port: Option<u16>,
    pub key: Option<String>,
    pub mac: Option<[u8; 6]>,
    pub name: Option<String>,
    /// UI Firmware Ver `V1.%d` where `%d = record[0x67] + 0x17f`.
    pub firmware: Option<String>,
    #[allow(dead_code)]
    pub firmware_raw: Option<u8>,
    pub max_interval_ms: Option<u8>,
    pub max_frame_len: Option<u16>,
    pub dns: Option<Ipv4Addr>,
    /// ASCII Dest. IP/Domain from Settings (may differ from packed `dest_ip`).
    pub dest_host_ascii: Option<String>,
    pub reconnect_s: Option<u8>,
    pub keepalive_s: Option<u8>,
    pub http_port: Option<u16>,
    pub udp_group: Option<Ipv4Addr>,
    /// `0x14`: 0 TCP Server, 1 TCP Client, 2 UDP, 3 UDP Group.
    pub work_mode: Option<u8>,
    pub work_mode_label: Option<&'static str>,
    /// Decoded baud from `0x25` device index.
    pub baud: Option<u32>,
    #[allow(dead_code)]
    pub baud_index: Option<u8>,
    /// `0x30`: 0 None, 1 Odd, 2 Even, 3 Mark, 4 Space.
    pub parity: Option<u8>,
    pub parity_label: Option<&'static str>,
    /// `0x38`: 0 Static, 1 DHCP.
    pub ip_mode: Option<u8>,
    pub ip_mode_label: Option<&'static str>,
    /// `0x39`: 0 None, 1 CTS/RTS, 2 DSR/DTR, 3 XON/XOFF.
    pub flow: Option<u8>,
    pub flow_label: Option<&'static str>,
    /// `0x3a`: 0 Static, 1 Dynamic.
    pub dest_mode: Option<u8>,
    pub dest_mode_label: Option<&'static str>,
    /// Actual data bits (8/7/6/5) from index at `0x3b`.
    pub data_bits: Option<u8>,
    /// `0x3c`: 0 None, 1 Modbus_TCP, 2 REAL_COM.
    pub transfer_protocol: Option<u8>,
    pub transfer_protocol_label: Option<&'static str>,
    /// Stop bits 1 or 2 from `0x72` bit0.
    pub stop_bits: Option<u8>,
    /// `0x36` — More Advanced RS485 idle ms.
    pub rs485_idle_ms: Option<u8>,
    /// `0x71 != 0` — Enable RS485 Multi-Host.
    pub rs485_multi_host: Option<bool>,
    /// UI wait ms = `0x71 << 5` (0 when multi-host off). Range 0..=8160 in 32 ms steps.
    pub rs485_wait_ms: Option<u16>,
    /// `0x37 != 0` — Enable RS485 bus conflict detection.
    pub rs485_conflict: Option<bool>,
    /// Raw gateway code at `0x37` (0/2/3/4); meaningful when conflict is on.
    #[allow(dead_code)]
    pub rs485_gateway_code: Option<u8>,
    /// UI combo index 0..=3 derived like `FUN_004157d0`.
    pub rs485_gateway: Option<u8>,
    pub rs485_gateway_label: Option<&'static str>,
    /// `0x6f` — Enable send parameter every N minutes.
    pub send_param_min: Option<u8>,
    /// UI “Restart for no data” seconds (= keepalive × 5).
    pub restart_no_data_s: Option<u16>,
    /// Raw `0x68` — Device Settings “Function of the device” capability bitfield.
    pub flags_0x68: Option<u8>,
    /// Decoded capability names from `0x68` (firmware-reported; UI checkboxes are disabled).
    pub device_functions: Vec<&'static str>,
    /// Raw `0x6e` — still largely unmapped (not the Function-of-device list).
    pub flags_0x6e: Option<u8>,
}

/// Bias added to record `0x67` for Device Settings `Format("V1.%d")`.
pub const FIRMWARE_VER_BIAS: u16 = 0x17f;

/// Multi-host / instruction-timeout notes (Waveshare web UI “Muiti-Host Settings”).
pub const RS485_MULTI_HOST_NOTES: &str = "\
1. Multi-host is always enabled when Protocol is Modbus TCP to RTU.\n\
2. Time out is always 0 when Multi-host is disabled.\n\
3. Time out only can be set as a multiple of 32 ms (web: 32~8000; VirCom UI: 0~8191).";

/// `0x68` bit → Device Settings “Function of the device” label.
/// Bound in VirCom via DDX_Check `0x406`..=`0x40d` ← members filled from `record[0x68]`
/// (`FUN_0041b300`); dialog styles are `WS_DISABLED` (capability display, not settings).
pub const DEVICE_FUNCTION_BITS: [(u8, &'static str); 8] = [
    (0, "Web Download"),
    (1, "DNS System"),
    (2, "REAL_COM Protocol"),
    (3, "Modbus TCP To RTU"),
    (4, "Serial Command"),
    (5, "DHCP Support"),
    (6, "Storage Extend"),
    (7, "Multi-TCP Connection"),
];

pub fn decode_device_functions(flags: u8) -> Vec<&'static str> {
    DEVICE_FUNCTION_BITS
        .iter()
        .filter(|(bit, _)| flags & (1 << bit) != 0)
        .map(|(_, name)| *name)
        .collect()
}

#[derive(Debug, Clone)]
pub struct FoundDevice {
    pub from: SocketAddr,
    pub raw: Vec<u8>,
    pub record: DeviceRecord,
}

pub fn search(timeout: Duration) -> Result<Vec<FoundDevice>> {
    let sock = open_mgmt_socket()?;
    let mut pkt = [0u8; SEARCH_PKT_LEN];
    pkt[0] = ZL_MAGIC[0];
    pkt[1] = ZL_MAGIC[1];
    pkt[2] = CMD_SEARCH;

    let dest = SocketAddr::from(SocketAddrV4::new(Ipv4Addr::BROADCAST, DEVICE_MGMT_PORT));
    sock.send_to(&pkt, dest)
        .with_context(|| format!("sendto {dest} ZL search ({SEARCH_PKT_LEN} bytes)"))?;
    info!(%dest, len = SEARCH_PKT_LEN, "sent ZLAN device broadcast search");

    let found = collect_replies(&sock, timeout)?;
    Ok(found)
}

/// GET settings = discovery reply for one device (by IP and/or MAC).
pub fn get_device(
    timeout: Duration,
    want_ip: Option<Ipv4Addr>,
    want_mac: Option<[u8; 6]>,
) -> Result<FoundDevice> {
    let found = search(timeout)?;
    pick_device(found, want_ip, want_mac)
}

/// SET settings: patch record fields, broadcast `ZL|0x02|167` twice, then
/// re-GET to confirm (device may briefly go quiet while applying).
pub fn set_device(
    timeout: Duration,
    want_ip: Option<Ipv4Addr>,
    want_mac: Option<[u8; 6]>,
    patch: &RecordPatch,
    settle: Duration,
) -> Result<FoundDevice> {
    let before = get_device(timeout, want_ip, want_mac)?;
    let payload = record_bytes(&before)?;
    let mut patched = payload;
    apply_patch(&mut patched, patch)?;

    let mut pkt = Vec::with_capacity(SEARCH_PKT_LEN);
    pkt.extend_from_slice(&ZL_MAGIC);
    pkt.push(CMD_SET);
    pkt.extend_from_slice(&patched);
    if pkt.len() != SEARCH_PKT_LEN {
        anyhow::bail!("SET packet len {} != {SEARCH_PKT_LEN}", pkt.len());
    }

    let sock = open_mgmt_socket()?;
    let dest = SocketAddr::from(SocketAddrV4::new(Ipv4Addr::BROADCAST, DEVICE_MGMT_PORT));
    for i in 1..=2 {
        sock.send_to(&pkt, dest)
            .with_context(|| format!("SET send #{i} to {dest}"))?;
        info!(%dest, n = i, "sent ZLAN Modify Setting (cmd=0x02)");
    }

    std::thread::sleep(settle);
    let after = get_device(timeout + settle, want_ip.or(before.record.ip), want_mac.or(before.record.mac))?;
    Ok(after)
}

pub fn pick_device(
    found: Vec<FoundDevice>,
    want_ip: Option<Ipv4Addr>,
    want_mac: Option<[u8; 6]>,
) -> Result<FoundDevice> {
    let mut matched: Vec<_> = found
        .into_iter()
        .filter(|d| {
            let ip_ok = want_ip.map(|ip| d.record.ip == Some(ip)).unwrap_or(true);
            let mac_ok = want_mac.map(|m| d.record.mac == Some(m)).unwrap_or(true);
            ip_ok && mac_ok
        })
        .collect();
    match matched.len() {
        0 => anyhow::bail!("no matching device (try discover; check --ip / --mac)"),
        1 => Ok(matched.pop().unwrap()),
        n => anyhow::bail!("{n} devices matched; pass --ip and/or --mac to select one"),
    }
}

pub fn record_bytes(dev: &FoundDevice) -> Result<[u8; DEVICE_PARAM_LEN]> {
    if dev.raw.len() < 3 + DEVICE_PARAM_LEN {
        anyhow::bail!("device raw packet too short ({})", dev.raw.len());
    }
    let mut out = [0u8; DEVICE_PARAM_LEN];
    out.copy_from_slice(&dev.raw[3..3 + DEVICE_PARAM_LEN]);
    Ok(out)
}

pub fn apply_patch(rec: &mut [u8], patch: &RecordPatch) -> Result<()> {
    if rec.len() < DEVICE_PARAM_LEN {
        anyhow::bail!("record too short");
    }
    if let Some(ip) = patch.ip {
        write_ipv4(rec, 0, ip);
    }
    if let Some(ip) = patch.netmask {
        write_ipv4(rec, 4, ip);
    }
    if let Some(ip) = patch.gateway {
        write_ipv4(rec, 8, ip);
    }
    if let Some(ip) = patch.dest_ip {
        write_ipv4(rec, 12, ip);
    }
    if let Some(p) = patch.local_port {
        write_u16_be(rec, 16, p);
    }
    if let Some(p) = patch.dest_port {
        write_u16_be(rec, 18, p);
    }
    if let Some(ref key) = patch.key {
        write_fixed_ascii(rec, 0x15, 10, key)?;
    }
    if let Some(ref name) = patch.name {
        write_cstring(rec, 0x26, 16, name)?;
    }
    if let Some(v) = patch.max_interval_ms {
        rec[0x31] = v;
    }
    if let Some(v) = patch.max_frame_len {
        write_u16_be(rec, 0x32, v);
    }
    if let Some(ip) = patch.dns {
        write_ipv4(rec, 0x3e, ip);
    }
    if let Some(ref host) = patch.dest_host_ascii {
        write_cstring(rec, 0x42, 32, host)?;
    }
    if let Some(v) = patch.reconnect_s {
        rec[0x60] = v;
    }
    if let Some(v) = patch.keepalive_s {
        rec[0x61] = v;
    }
    if let Some(v) = patch.http_port {
        write_u16_be(rec, 0x62, v);
    }
    if let Some(ip) = patch.udp_group {
        write_ipv4(rec, 0x69, ip);
    }
    if let Some(v) = patch.work_mode {
        if v > 3 {
            anyhow::bail!("work_mode must be 0..=3 (got {v})");
        }
        rec[0x14] = v;
    }
    if let Some(baud) = patch.baud {
        rec[0x25] = baud_to_index(baud)?;
    }
    if let Some(v) = patch.parity {
        if v > 4 {
            anyhow::bail!("parity must be 0..=4 (got {v})");
        }
        rec[0x30] = v;
    }
    if let Some(v) = patch.ip_mode {
        if v > 1 {
            anyhow::bail!("ip_mode must be 0 (Static) or 1 (DHCP)");
        }
        rec[0x38] = v;
    }
    if let Some(v) = patch.flow {
        if v > 3 {
            anyhow::bail!("flow must be 0..=3 (got {v})");
        }
        rec[0x39] = v;
    }
    if let Some(v) = patch.dest_mode {
        if v > 1 {
            anyhow::bail!("dest_mode must be 0 (Static) or 1 (Dynamic)");
        }
        rec[0x3a] = v;
    }
    if let Some(bits) = patch.data_bits {
        rec[0x3b] = data_bits_to_index(bits)?;
    }
    if let Some(v) = patch.transfer_protocol {
        if v > 2 {
            anyhow::bail!("transfer_protocol must be 0..=2 (got {v})");
        }
        rec[0x3c] = v;
    }
    if let Some(stop) = patch.stop_bits {
        if stop != 1 && stop != 2 {
            anyhow::bail!("stop_bits must be 1 or 2");
        }
        let bit = u8::from(stop == 2);
        rec[0x72] = (rec[0x72] & !1) | bit;
    }
    if let Some(v) = patch.rs485_idle_ms {
        rec[0x36] = v;
    }
    // Gateway combo first: mirrors FUN_00415fc0 side effects on enables.
    if let Some(combo) = patch.rs485_gateway {
        apply_rs485_gateway_combo(rec, combo)?;
    }
    if let Some(en) = patch.rs485_conflict {
        if en > 1 {
            anyhow::bail!("rs485_conflict must be 0 or 1");
        }
        if en == 0 {
            rec[0x37] = 0;
        } else if rec[0x37] == 0 {
            // FUN_00415d10 defaults gateway type to Auto query (stored 3).
            rec[0x37] = 3;
        }
    }
    if let Some(en) = patch.rs485_multi_host {
        if en > 1 {
            anyhow::bail!("rs485_multi_host must be 0 or 1");
        }
        if en == 0 {
            rec[0x71] = 0;
        } else if rec[0x71] == 0 {
            rec[0x71] = encode_rs485_wait_units(default_rs485_wait_ms(rec[0x25]))?;
        }
    }
    if let Some(ms) = patch.rs485_wait_ms {
        if ms > 8191 {
            anyhow::bail!("rs485_wait_ms must be 0..=8191");
        }
        if ms == 0 {
            rec[0x71] = 0;
        } else {
            rec[0x71] = encode_rs485_wait_units(ms)?;
        }
    }
    if let Some(v) = patch.send_param_min {
        rec[0x6f] = v;
    }
    Ok(())
}

/// UI combo → record `0x37` / enables (`FUN_00415fc0`).
fn apply_rs485_gateway_combo(rec: &mut [u8], combo: u8) -> Result<()> {
    match combo {
        0 => {
            // Auto query storage type
            rec[0x37] = 3;
            ensure_rs485_multi_host_on(rec)?;
        }
        1 => {
            // Multi-host non-storage type
            rec[0x37] = 2;
            ensure_rs485_multi_host_on(rec)?;
        }
        2 => {
            // Device Client & Slave mode
            rec[0x37] = 4;
            ensure_rs485_multi_host_on(rec)?;
        }
        3 => {
            // Simple Modbus TCP to RTU — disables multi-host + conflict
            rec[0x37] = 0;
            rec[0x71] = 0;
        }
        _ => anyhow::bail!("rs485_gateway must be 0..=3 (got {combo})"),
    }
    Ok(())
}

fn ensure_rs485_multi_host_on(rec: &mut [u8]) -> Result<()> {
    if rec[0x71] == 0 {
        rec[0x71] = encode_rs485_wait_units(default_rs485_wait_ms(rec[0x25]))?;
    }
    Ok(())
}

/// VirCom read path: `display_ms = units << 5` (`FUN_0041d080`).
pub fn decode_rs485_wait_ms(units: u8) -> u16 {
    u16::from(units) << 5
}

/// Encode wait for record `0x71`. Uses `ms >> 5` so GET of the live 3360 ms
/// value (`units=105`) round-trips. VirCom's own DDX write uses `(ms>>5)+1`
/// (off-by-one vs its read path). Rejects values that would store as 0 (<32 ms).
pub fn encode_rs485_wait_units(ms: u16) -> Result<u8> {
    if ms < 32 {
        anyhow::bail!("rs485_wait_ms must be >= 32 (VirCom rejects wait>>5 == 0)");
    }
    let units = ms >> 5;
    if units > 255 {
        anyhow::bail!("rs485_wait_ms too large for one-byte encoding");
    }
    Ok(units as u8)
}

/// Default wait when enabling multi-host without an explicit value
/// (`FUN_00415fc0` / `FUN_0041cce0` using `DAT_00468ae4`).
fn default_rs485_wait_ms(baud_index: u8) -> u16 {
    // Char-time table indexed by UI-remapped baud (`FUN_0041a830`).
    const CHAR_MS: [u32; 16] = [50, 25, 14, 7, 4, 3, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1];
    let remap = if baud_index > 13 {
        baud_index.saturating_sub(14)
    } else {
        baud_index.saturating_add(2)
    };
    let t = CHAR_MS.get(remap as usize).copied().unwrap_or(2);
    let idle_floor = (t * 2 + 1).max(0x14);
    let wait = t * 0x21 + 0x6e + idle_floor;
    wait.min(8191) as u16
}

/// Map stored `0x37` + multi-host enable → UI combo (`FUN_004157d0`).
fn rs485_gateway_combo(multi_host: bool, code: u8) -> u8 {
    if !multi_host {
        return 3; // Simple Modbus TCP to RTU
    }
    match code {
        2 => 1, // Multi-host non-storage
        4 => 2, // Device Client & Slave
        _ => 0, // Auto query storage (includes stored 3)
    }
}

fn rs485_gateway_combo_name(combo: u8) -> Option<&'static str> {
    Some(match combo {
        0 => "Auto query storage",
        1 => "Multi-host non-storage",
        2 => "Device Client & Slave",
        3 => "Simple Modbus TCP to RTU",
        _ => return None,
    })
}

fn open_mgmt_socket() -> Result<UdpSocket> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .context("bind UDP for device management")?;
    sock.set_broadcast(true).context("SO_BROADCAST")?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .context("set read timeout")?;
    Ok(sock)
}

fn collect_replies(sock: &UdpSocket, timeout: Duration) -> Result<Vec<FoundDevice>> {
    let deadline = Instant::now() + timeout;
    let mut found = Vec::new();
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let data = &buf[..n];
                debug!(%from, n, "UDP reply");
                if let Some(dev) = parse_search_reply(from, data) {
                    found.push(dev);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => continue,
            Err(e) => return Err(e).context("recvfrom device management"),
        }
    }
    found.sort_by_key(|d| d.from.to_string());
    found.dedup_by_key(|d| d.from.ip());
    Ok(found)
}

pub fn parse_search_reply(from: SocketAddr, data: &[u8]) -> Option<FoundDevice> {
    if data.len() < 3 + DEVICE_PARAM_LEN || data[0] != ZL_MAGIC[0] || data[1] != ZL_MAGIC[1] {
        return None;
    }
    if data[2] != CMD_REPLY {
        debug!(type_byte = data[2], "skip non-reply ZL packet");
        return None;
    }
    let payload = &data[3..3 + DEVICE_PARAM_LEN];
    Some(FoundDevice {
        from,
        raw: data[..3 + DEVICE_PARAM_LEN].to_vec(),
        record: parse_device_record(payload),
    })
}

pub fn print_device(d: &FoundDevice) {
    let r = &d.record;
    println!(
        "{}\n  name={}  id={}  key={:?}  firmware={}\n  ip={:?}  mask={:?}  gw={:?}  ip_mode={}\n  work_mode={}  transfer={}  dest_mode={}\n  local_port={:?}  dest={:?}:{:?}  dest_host={:?}\n          serial={}  flow={}\n  dns={:?}  http={:?}  keepalive={:?}s  reconnect={:?}s  restart_no_data={:?}s\n  frame_len={:?}  interval={:?}ms  udp_group={:?}  send_param={:?}min\n  rs485  multi_host={:?}  wait={:?}ms  conflict={:?}  gateway={}  idle={:?}ms\n  functions({}) [{}]\n  flags 0x68={:?} 0x6e={:?}\n  raw={} bytes",
        d.from,
        r.name.as_deref().unwrap_or("-"),
        r.mac.map(format_mac).unwrap_or_else(|| "-".into()),
        r.key,
        r.firmware.as_deref().unwrap_or("-"),
        r.ip,
        r.netmask,
        r.gateway,
        label(r.ip_mode_label, r.ip_mode),
        label(r.work_mode_label, r.work_mode),
        label(r.transfer_protocol_label, r.transfer_protocol),
        label(r.dest_mode_label, r.dest_mode),
        r.local_port,
        r.dest_ip,
        r.dest_port,
        r.dest_host_ascii,
        format_serial(r),
        label(r.flow_label, r.flow),
        r.dns,
        r.http_port,
        r.keepalive_s,
        r.reconnect_s,
        r.restart_no_data_s,
        r.max_frame_len,
        r.max_interval_ms,
        r.udp_group,
        r.send_param_min,
        r.rs485_multi_host,
        r.rs485_wait_ms,
        r.rs485_conflict,
        label(r.rs485_gateway_label, r.rs485_gateway),
        r.rs485_idle_ms,
        r.device_functions.len(),
        r.device_functions.join(", "),
        r.flags_0x68.map(|b| format!("0x{b:02x}")),
        r.flags_0x6e.map(|b| format!("0x{b:02x}")),
        d.raw.len(),
    );
}

fn label(name: Option<&str>, raw: Option<u8>) -> String {
    match (name, raw) {
        (Some(n), Some(v)) => format!("{n}({v})"),
        (Some(n), None) => n.to_string(),
        (None, Some(v)) => v.to_string(),
        (None, None) => "-".into(),
    }
}

fn format_serial(r: &DeviceRecord) -> String {
    let baud = r
        .baud
        .map(|b| b.to_string())
        .unwrap_or_else(|| "-".into());
    let bits = r
        .data_bits
        .map(|b| b.to_string())
        .unwrap_or_else(|| "?".into());
    let parity = match r.parity {
        Some(0) => "N",
        Some(1) => "O",
        Some(2) => "E",
        Some(3) => "M",
        Some(4) => "S",
        _ => "?",
    };
    let stop = r
        .stop_bits
        .map(|b| b.to_string())
        .unwrap_or_else(|| "?".into());
    format!("{baud} {bits}{parity}{stop}")
}

pub fn parse_device_record(p: &[u8]) -> DeviceRecord {
    let work_mode = p.get(0x14).copied();
    let baud_index = p.get(0x25).copied();
    let parity = p.get(0x30).copied();
    let ip_mode = p.get(0x38).copied();
    let flow = p.get(0x39).copied();
    let dest_mode = p.get(0x3a).copied();
    let data_bits_idx = p.get(0x3b).copied();
    let transfer_protocol = p.get(0x3c).copied();
    let stop_bit = p.get(0x72).map(|b| b & 1);
    let keepalive_s = p.get(0x61).copied();
    let wait_units = p.get(0x71).copied();
    let gateway_code = p.get(0x37).copied();
    let multi_host = wait_units.map(|u| u != 0);
    let conflict = gateway_code.map(|c| c != 0);
    let gateway_combo = match (multi_host, gateway_code) {
        (Some(mh), Some(code)) => Some(rs485_gateway_combo(mh, code)),
        _ => None,
    };
    let firmware_raw = p.get(0x67).copied();
    DeviceRecord {
        ip: read_ipv4(p, 0),
        netmask: read_ipv4(p, 4),
        gateway: read_ipv4(p, 8),
        dest_ip: read_ipv4(p, 12),
        local_port: read_u16_be(p, 16),
        dest_port: read_u16_be(p, 18),
        key: read_fixed_ascii(p, 0x15, 10),
        mac: read_mac(p, 0x1f),
        name: read_cstring(p, 0x26, 32),
        firmware: firmware_raw.map(|b| format!("V1.{}", u16::from(b) + FIRMWARE_VER_BIAS)),
        firmware_raw,
        max_interval_ms: p.get(0x31).copied(),
        max_frame_len: read_u16_be(p, 0x32),
        dns: read_ipv4(p, 0x3e),
        dest_host_ascii: read_cstring(p, 0x42, 32).filter(|s| s.contains('.')),
        reconnect_s: p.get(0x60).copied(),
        keepalive_s,
        http_port: read_u16_be(p, 0x62),
        udp_group: read_ipv4(p, 0x69),
        work_mode,
        work_mode_label: work_mode.and_then(work_mode_name),
        baud: baud_index.and_then(index_to_baud),
        baud_index,
        parity,
        parity_label: parity.and_then(parity_name),
        ip_mode,
        ip_mode_label: ip_mode.and_then(ip_mode_name),
        flow,
        flow_label: flow.and_then(flow_name),
        dest_mode,
        dest_mode_label: dest_mode.and_then(dest_mode_name),
        data_bits: data_bits_idx.and_then(index_to_data_bits),
        transfer_protocol,
        transfer_protocol_label: transfer_protocol.and_then(transfer_protocol_name),
        stop_bits: stop_bit.map(|b| if b == 0 { 1 } else { 2 }),
        rs485_idle_ms: p.get(0x36).copied(),
        rs485_multi_host: multi_host,
        rs485_wait_ms: wait_units.map(decode_rs485_wait_ms),
        rs485_conflict: conflict,
        rs485_gateway_code: gateway_code,
        rs485_gateway: gateway_combo,
        rs485_gateway_label: gateway_combo.and_then(rs485_gateway_combo_name),
        send_param_min: p.get(0x6f).copied(),
        restart_no_data_s: keepalive_s.map(|k| u16::from(k) * 5),
        flags_0x68: p.get(0x68).copied(),
        device_functions: p
            .get(0x68)
            .copied()
            .map(decode_device_functions)
            .unwrap_or_default(),
        flags_0x6e: p.get(0x6e).copied(),
    }
}

/// Parse a hex `ALL_PARAM` / DEF_PARAM blob (167 bytes typical).
pub fn parse_all_param_hex(hex_str: &str) -> Result<Vec<u8>> {
    let clean: String = hex_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() % 2 != 0 {
        anyhow::bail!("odd-length ALL_PARAM hex");
    }
    let mut raw = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).context("hex digit")?;
        let lo = (bytes[i + 1] as char).to_digit(16).context("hex digit")?;
        raw.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(raw)
}

pub fn summarize_param_blob(raw: &[u8]) -> String {
    let rec = parse_device_record(raw);
    format!(
        "len={} name={:?} id={:?} ip={:?}/{:?} gw={:?} mode={:?}/{:?} xfer={:?} baud={:?} {}{}{} flow={:?} dest={:?}/{:?} ports={:?}/{:?} dns={:?} http={:?} ka={:?}/reconn={:?} frame={:?}/{:?}ms udp_group={:?} dest_host={:?}",
        raw.len(),
        rec.name,
        rec.mac.map(format_mac),
        rec.ip,
        rec.netmask,
        rec.gateway,
        rec.work_mode_label,
        rec.ip_mode_label,
        rec.transfer_protocol_label,
        rec.baud,
        rec.data_bits.map(|b| b.to_string()).unwrap_or_default(),
        rec.parity_label.unwrap_or(""),
        rec.stop_bits.map(|b| b.to_string()).unwrap_or_default(),
        rec.flow_label,
        rec.dest_ip,
        rec.dest_port,
        rec.local_port,
        rec.dest_port,
        rec.dns,
        rec.http_port,
        rec.keepalive_s,
        rec.reconnect_s,
        rec.max_frame_len,
        rec.max_interval_ms,
        rec.udp_group,
        rec.dest_host_ascii,
    )
}

pub fn index_to_baud(index: u8) -> Option<u32> {
    DEVICE_BAUD_TABLE
        .iter()
        .find(|(i, _)| *i == index)
        .map(|(_, b)| *b)
}

pub fn baud_to_index(baud: u32) -> Result<u8> {
    DEVICE_BAUD_TABLE
        .iter()
        .find(|(_, b)| *b == baud)
        .map(|(i, _)| *i)
        .ok_or_else(|| anyhow::anyhow!("unsupported baud {baud}"))
}

fn index_to_data_bits(index: u8) -> Option<u8> {
    match index {
        0 => Some(8),
        1 => Some(7),
        2 => Some(6),
        3 => Some(5),
        _ => None,
    }
}

fn data_bits_to_index(bits: u8) -> Result<u8> {
    match bits {
        8 => Ok(0),
        7 => Ok(1),
        6 => Ok(2),
        5 => Ok(3),
        _ => anyhow::bail!("data_bits must be 5/6/7/8"),
    }
}

fn work_mode_name(v: u8) -> Option<&'static str> {
    Some(match v {
        0 => "TCP Server",
        1 => "TCP Client",
        2 => "UDP",
        3 => "UDP Group",
        _ => return None,
    })
}

fn ip_mode_name(v: u8) -> Option<&'static str> {
    Some(match v {
        0 => "Static",
        1 => "DHCP",
        _ => return None,
    })
}

fn dest_mode_name(v: u8) -> Option<&'static str> {
    Some(match v {
        0 => "Static",
        1 => "Dynamic",
        _ => return None,
    })
}

fn parity_name(v: u8) -> Option<&'static str> {
    Some(match v {
        0 => "None",
        1 => "Odd",
        2 => "Even",
        3 => "Mark",
        4 => "Space",
        _ => return None,
    })
}

fn flow_name(v: u8) -> Option<&'static str> {
    Some(match v {
        0 => "None",
        1 => "CTS/RTS",
        2 => "DSR/DTR",
        3 => "XON/XOFF",
        _ => return None,
    })
}

fn transfer_protocol_name(v: u8) -> Option<&'static str> {
    Some(match v {
        0 => "None",
        1 => "Modbus_TCP",
        2 => "REAL_COM",
        _ => return None,
    })
}

pub fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn read_ipv4(p: &[u8], off: usize) -> Option<Ipv4Addr> {
    let b = p.get(off..off + 4)?;
    Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
}

fn write_ipv4(p: &mut [u8], off: usize, ip: Ipv4Addr) {
    p[off..off + 4].copy_from_slice(&ip.octets());
}

fn read_u16_be(p: &[u8], off: usize) -> Option<u16> {
    let b = p.get(off..off + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn write_u16_be(p: &mut [u8], off: usize, v: u16) {
    p[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

fn write_fixed_ascii(p: &mut [u8], off: usize, len: usize, s: &str) -> Result<()> {
    let b = s.as_bytes();
    if b.len() > len {
        anyhow::bail!("value longer than {len} bytes: {s}");
    }
    p[off..off + len].fill(0x20);
    p[off..off + b.len()].copy_from_slice(b);
    Ok(())
}

fn write_cstring(p: &mut [u8], off: usize, max: usize, s: &str) -> Result<()> {
    let b = s.as_bytes();
    if b.len() >= max {
        anyhow::bail!("cstring longer than {} bytes: {s}", max - 1);
    }
    p[off..off + max].fill(0);
    p[off..off + b.len()].copy_from_slice(b);
    Ok(())
}

fn read_mac(p: &[u8], off: usize) -> Option<[u8; 6]> {
    let b = p.get(off..off + 6)?;
    let mut mac = [0u8; 6];
    mac.copy_from_slice(b);
    Some(mac)
}

fn read_fixed_ascii(p: &[u8], off: usize, len: usize) -> Option<String> {
    let b = p.get(off..off + len)?;
    if !b.iter().all(|&c| (0x20..0x7f).contains(&c)) {
        return None;
    }
    Some(String::from_utf8_lossy(b).trim_end().to_string())
}

fn read_cstring(p: &[u8], off: usize, max: usize) -> Option<String> {
    let end = (off + max).min(p.len());
    let b = p.get(off..end)?;
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    if n == 0 {
        return None;
    }
    let s = &b[..n];
    if !s.iter().all(|&c| (0x20..0x7f).contains(&c)) {
        return None;
    }
    Some(String::from_utf8_lossy(s).into_owned())
}
