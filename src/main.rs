//! ZLAN VirCom Device Manage over UDP (network only).
//!
//! Reconstructed from static analysis of `binary/VirCom_en.exe`
//! (SHA-256 `8324d89747da80a3f85b44554ced27eeb10975b912c6f175c3c1957c61184199`)
//! with REA + Ghidra 12.2.
//!
//! Scope: UDP search + param GET/SET on `:1092` (`ZL` cmds 0x00/0x01/0x02).
//! Host serial bridging / PTY / FabulaTech are intentionally out of scope for now.

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use std::net::Ipv4Addr;
use std::time::Duration;
use tracing::info;
use tracing_subscriber::EnvFilter;
use vircom::discover::{self, RecordPatch, RS485_MULTI_HOST_NOTES};

#[derive(Parser, Debug)]
#[command(
    name = "vircom-cli",
    version = env!("CARGO_PKG_VERSION"),
    about = "ZLAN device manage over UDP (network only)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// UDP broadcast device search (Manage → Device Manage / Auto Search)
    ///
    /// Sends a 170-byte `ZL` probe to `255.255.255.255:1092` (`FUN_0042ee90`).
    Discover {
        /// How long to wait for replies (VirCom polls ~260 ms; default longer)
        #[arg(long, default_value_t = 1500)]
        timeout_ms: u64,
        /// Optional `[DEF_PARAM] ALL_PARAM=` hex to dump/summarize
        #[arg(long)]
        all_param_hex: Option<String>,
    },
    /// Get device settings (same as discovery reply / Device Settings view)
    DeviceGet {
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
        /// Select by device IP (e.g. 172.16.8.55)
        #[arg(long)]
        ip: Option<Ipv4Addr>,
        /// Select by MAC / Dev ID (e.g. 28:74:f9:6a:2c:76 or 2874F96A2C76)
        #[arg(long)]
        mac: Option<String>,
        /// Also print raw 167-byte record as hex
        #[arg(long)]
        hex: bool,
    },
    /// Set device settings (Modify Setting → UDP `ZL|0x02|record` ×2)
    #[command(after_help = RS485_MULTI_HOST_NOTES)]
    DeviceSet {
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 2500)]
        settle_ms: u64,
        #[arg(long)]
        ip: Option<Ipv4Addr>,
        #[arg(long)]
        mac: Option<String>,
        #[arg(long)]
        set_ip: Option<Ipv4Addr>,
        #[arg(long)]
        set_mask: Option<Ipv4Addr>,
        #[arg(long)]
        set_gateway: Option<Ipv4Addr>,
        #[arg(long)]
        set_dest_ip: Option<Ipv4Addr>,
        #[arg(long)]
        set_local_port: Option<u16>,
        #[arg(long)]
        set_dest_port: Option<u16>,
        #[arg(long)]
        set_name: Option<String>,
        #[arg(long)]
        set_key: Option<String>,
        #[arg(long)]
        set_dns: Option<Ipv4Addr>,
        #[arg(long)]
        set_dest_host: Option<String>,
        #[arg(long)]
        set_keepalive: Option<u8>,
        #[arg(long)]
        set_reconnect: Option<u8>,
        #[arg(long)]
        set_http_port: Option<u16>,
        #[arg(long)]
        set_frame_len: Option<u16>,
        #[arg(long)]
        set_interval_ms: Option<u8>,
        #[arg(long)]
        set_udp_group: Option<Ipv4Addr>,
        /// 0 TCP Server, 1 TCP Client, 2 UDP, 3 UDP Group
        #[arg(long)]
        set_work_mode: Option<u8>,
        /// Device UART baud (network-settable field in the param blob)
        #[arg(long)]
        set_baud: Option<u32>,
        /// 0 None, 1 Odd, 2 Even, 3 Mark, 4 Space
        #[arg(long)]
        set_parity: Option<u8>,
        /// 0 Static, 1 DHCP
        #[arg(long)]
        set_ip_mode: Option<u8>,
        /// 0 None, 1 CTS/RTS, 2 DSR/DTR, 3 XON/XOFF
        #[arg(long)]
        set_flow: Option<u8>,
        /// 0 Static, 1 Dynamic
        #[arg(long)]
        set_dest_mode: Option<u8>,
        /// 5, 6, 7, or 8
        #[arg(long)]
        set_data_bits: Option<u8>,
        /// 0 None, 1 Modbus_TCP, 2 REAL_COM
        #[arg(long)]
        set_transfer_protocol: Option<u8>,
        /// 1 or 2
        #[arg(long)]
        set_stop_bits: Option<u8>,
        /// RS485 bus-idle gate ms (More Advanced / Waveshare conflict gap)
        #[arg(long)]
        set_rs485_idle_ms: Option<u8>,
        /// 0/1 — Enable RS485 Multi-Host (forced on for Modbus TCP↔RTU gateway types)
        #[arg(long)]
        set_rs485_multi_host: Option<u8>,
        /// Instruction / max query wait ms; multiple of 32 (32..=8191; 0 when multi-host off)
        #[arg(long)]
        set_rs485_wait_ms: Option<u16>,
        /// 0/1 — Enable RS485 bus conflict detection
        #[arg(long)]
        set_rs485_conflict: Option<u8>,
        /// 0 Auto query, 1 Multi-host non-storage, 2 Device Client & Slave, 3 Simple Modbus TCP to RTU
        #[arg(long)]
        set_rs485_gateway: Option<u8>,
        #[arg(long)]
        set_send_param_min: Option<u8>,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("vircom=info".parse()?))
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Command::Discover {
            timeout_ms,
            all_param_hex,
        } => {
            if let Some(hx) = all_param_hex {
                let raw = discover::parse_all_param_hex(&hx)?;
                println!("ALL_PARAM: {}", discover::summarize_param_blob(&raw));
            }
            info!(
                port = discover::DEVICE_MGMT_PORT,
                timeout_ms,
                "ZLAN UDP broadcast device search"
            );
            let found = discover::search(Duration::from_millis(timeout_ms))?;
            if found.is_empty() {
                println!(
                    "(no devices replied on UDP {}/broadcast — need ZLAN hardware on LAN)",
                    discover::DEVICE_MGMT_PORT
                );
            }
            for d in &found {
                discover::print_device(d);
            }
        }
        Command::DeviceGet {
            timeout_ms,
            ip,
            mac,
            hex,
        } => {
            let mac = mac.map(|s| parse_mac(&s)).transpose()?;
            let d = discover::get_device(Duration::from_millis(timeout_ms), ip, mac)?;
            discover::print_device(&d);
            if hex {
                let rec = discover::record_bytes(&d)?;
                println!("{}", rec.iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
        }
        Command::DeviceSet {
            timeout_ms,
            settle_ms,
            ip,
            mac,
            set_ip,
            set_mask,
            set_gateway,
            set_dest_ip,
            set_local_port,
            set_dest_port,
            set_name,
            set_key,
            set_dns,
            set_dest_host,
            set_keepalive,
            set_reconnect,
            set_http_port,
            set_frame_len,
            set_interval_ms,
            set_udp_group,
            set_work_mode,
            set_baud,
            set_parity,
            set_ip_mode,
            set_flow,
            set_dest_mode,
            set_data_bits,
            set_transfer_protocol,
            set_stop_bits,
            set_rs485_idle_ms,
            set_rs485_multi_host,
            set_rs485_wait_ms,
            set_rs485_conflict,
            set_rs485_gateway,
            set_send_param_min,
        } => {
            let mac = mac.map(|s| parse_mac(&s)).transpose()?;
            let patch = RecordPatch {
                ip: set_ip,
                netmask: set_mask,
                gateway: set_gateway,
                dest_ip: set_dest_ip,
                local_port: set_local_port,
                dest_port: set_dest_port,
                key: set_key,
                name: set_name,
                max_interval_ms: set_interval_ms,
                max_frame_len: set_frame_len,
                dns: set_dns,
                dest_host_ascii: set_dest_host,
                reconnect_s: set_reconnect,
                keepalive_s: set_keepalive,
                http_port: set_http_port,
                udp_group: set_udp_group,
                work_mode: set_work_mode,
                baud: set_baud,
                parity: set_parity,
                ip_mode: set_ip_mode,
                flow: set_flow,
                dest_mode: set_dest_mode,
                data_bits: set_data_bits,
                transfer_protocol: set_transfer_protocol,
                stop_bits: set_stop_bits,
                rs485_idle_ms: set_rs485_idle_ms,
                rs485_multi_host: set_rs485_multi_host,
                rs485_wait_ms: set_rs485_wait_ms,
                rs485_conflict: set_rs485_conflict,
                rs485_gateway: set_rs485_gateway,
                send_param_min: set_send_param_min,
            };
            if patch_empty(&patch) {
                bail!("pass at least one --set-* field");
            }
            let after = discover::set_device(
                Duration::from_millis(timeout_ms),
                ip,
                mac,
                &patch,
                Duration::from_millis(settle_ms),
            )?;
            println!("after SET:");
            discover::print_device(&after);
        }
    }
    Ok(())
}

fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        bail!("MAC must be 6 bytes (got {s})");
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

fn patch_empty(p: &RecordPatch) -> bool {
    p.ip.is_none()
        && p.netmask.is_none()
        && p.gateway.is_none()
        && p.dest_ip.is_none()
        && p.local_port.is_none()
        && p.dest_port.is_none()
        && p.key.is_none()
        && p.name.is_none()
        && p.max_interval_ms.is_none()
        && p.max_frame_len.is_none()
        && p.dns.is_none()
        && p.dest_host_ascii.is_none()
        && p.reconnect_s.is_none()
        && p.keepalive_s.is_none()
        && p.http_port.is_none()
        && p.udp_group.is_none()
        && p.work_mode.is_none()
        && p.baud.is_none()
        && p.parity.is_none()
        && p.ip_mode.is_none()
        && p.flow.is_none()
        && p.dest_mode.is_none()
        && p.data_bits.is_none()
        && p.transfer_protocol.is_none()
        && p.stop_bits.is_none()
        && p.rs485_idle_ms.is_none()
        && p.rs485_multi_host.is_none()
        && p.rs485_wait_ms.is_none()
        && p.rs485_conflict.is_none()
        && p.rs485_gateway.is_none()
        && p.send_param_min.is_none()
}
