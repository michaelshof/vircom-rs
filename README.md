# vircom

Network-only clone of ZLAN **VirCom** Device Manage: discover devices on the LAN and get/set their settings over UDP — no Windows app, no serial cable, no FabulaTech.

Protocol reconstructed from `../binary/VirCom_en.exe` (UDP `:1092`, `ZL` magic). Field map and evidence live under [`../evidence/`](../evidence/).

## Requirements

- Rust toolchain (`cargo`)
- Device on the same L2/broadcast domain as this host (VirCom uses `255.255.255.255:1092`)

## Build

```bash
cargo build --release
# CLI:  target/release/vircom-cli
# GUI:  target/release/vircom-gui
```

CLI-only (no egui):

```bash
cargo build --release --no-default-features --bin vircom-cli
```

Tagged releases (`v*`) build multi-platform `vircom-cli` + `vircom-gui` archives in CI and attach them to the GitHub Release (Linux x86_64/ARM64, macOS Intel/Apple Silicon, Windows x86_64).

Day-to-day:

```bash
cargo run --bin vircom-cli -- discover
cargo run --bin vircom-cli -- device-get --ip 172.16.8.55
cargo run --bin vircom-gui
```

## GUI

`vircom-gui` is a desktop Device Manage UI (egui) over the same UDP protocol:

- **Search** — broadcast discover, pick a device from the list
- Edit network / serial / advanced / framing / RS-485 fields
- **Write settings to device** / **Load settings from device**
- Window title and header show `v` + crate version

UDP work runs on a background thread so the window stays responsive.

## Commands

### `discover` — find devices

Broadcasts a 170-byte `ZL` search probe and prints every reply.

```bash
vircom-cli discover
vircom-cli discover --timeout-ms 3000
```

Example output:

```
172.16.8.55:1092
  name=ZLDEV0001  id=28:74:f9:6a:2c:76  ...
  work_mode=TCP Server(0)  transfer=Modbus_TCP(1)  ...
  serial=115200 8N1  flow=None(0)
  ...
```

### `device-get` — read settings

Same data as VirCom’s Device Settings dialog (the 167-byte UDP record).

```bash
vircom-cli device-get --ip 172.16.8.55
vircom-cli device-get --mac 28:74:f9:6a:2c:76
vircom-cli device-get --ip 172.16.8.55 --hex   # also dump raw record
```

If several devices answer and you pass neither `--ip` nor `--mac`, the command errors so you pick one.

### `device-set` — change settings

Reads the current record, patches fields, broadcasts `ZL|0x02|record` twice (VirCom “Modify Setting”), waits for the device to settle, then re-gets to confirm.

**Always select the target** with `--ip` and/or `--mac`. Pass at least one `--set-*` flag.

```bash
# keepalive 18 → 19
vircom-cli device-set --ip 172.16.8.55 --set-keepalive 19

# device UART / modes (still over UDP — these are device params, not host serial)
vircom-cli device-set --ip 172.16.8.55 --set-baud 115200 --set-data-bits 8 --set-parity 0 --set-stop-bits 1
vircom-cli device-set --ip 172.16.8.55 --set-work-mode 0 --set-transfer-protocol 1
vircom-cli device-set --ip 172.16.8.55 --set-rs485-gateway 1 --set-rs485-wait-ms 3360 --set-rs485-idle-ms 20
```

Useful timing knobs when the device is slow after SET:

```bash
vircom-cli device-set --ip 172.16.8.55 --set-keepalive 18 --timeout-ms 3000 --settle-ms 3000
```

## `--set-*` reference

| Flag | Meaning |
|------|---------|
| `--set-ip` / `--set-mask` / `--set-gateway` | IPv4 address, netmask, gateway |
| `--set-local-port` / `--set-dest-port` | Device local port / dest port |
| `--set-dest-ip` | Packed dest IP (Device Manage list column) |
| `--set-dest-host` | Dest IP/Domain ASCII (Settings field) |
| `--set-name` / `--set-key` | Device name / 10-char key |
| `--set-dns` / `--set-http-port` / `--set-udp-group` | DNS, HTTP port, UDP group IP |
| `--set-keepalive` / `--set-reconnect` | Seconds |
| `--set-frame-len` / `--set-interval-ms` | Max frame length / max interval |
| `--set-work-mode` | `0` TCP Server, `1` TCP Client, `2` UDP, `3` UDP Group |
| `--set-ip-mode` | `0` Static, `1` DHCP |
| `--set-dest-mode` | `0` Static, `1` Dynamic |
| `--set-transfer-protocol` | `0` None, `1` Modbus_TCP, `2` REAL_COM |
| `--set-baud` | Device UART baud (`300`…`460800` supported table) |
| `--set-data-bits` | `5` / `6` / `7` / `8` |
| `--set-parity` | `0` None, `1` Odd, `2` Even, `3` Mark, `4` Space |
| `--set-stop-bits` | `1` or `2` |
| `--set-flow` | `0` None, `1` CTS/RTS, `2` DSR/DTR, `3` XON/XOFF |
| `--set-rs485-idle-ms` | RS485 idle ms (bus-idle gate / Waveshare conflict gap) |
| `--set-rs485-multi-host` | `0`/`1` — Enable RS485 Multi-Host |
| `--set-rs485-wait-ms` | Instruction / max query wait ms (`32`..=`8191`; multiple of 32; stored as `ms>>5`) |
| `--set-rs485-conflict` | `0`/`1` — Enable RS485 bus conflict detection |
| `--set-rs485-gateway` | Modbus Gateway Type: `0` Auto query storage, `1` Multi-host non-storage, `2` Device Client & Slave, `3` Simple Modbus TCP to RTU |
| `--set-send-param-min` | “Enable send parameter every N min” |

Multi-host notes (also in `vircom-cli device-set --help` and the GUI RS-485 panel):

1. Multi-host is always enabled when Protocol is Modbus TCP to RTU.
2. Time out is always 0 when Multi-host is disabled.
3. Time out only can be set as a multiple of 32 ms.

UI “Restart for no data (s)” is not stored separately — VirCom shows `keepalive × 5`.

## Safety notes

- SET rewrites the full 167-byte record. Prefer changing one field at a time and confirming with `device-get`.
- Changing `--set-ip` / mask / gateway can make the device unreachable on your current subnet.
- Changing work mode / ports can drop whatever is talking to the device (e.g. Modbus on 502).

## Related

Field offsets and enum tables: [`../evidence/ui-field-map.txt`](../evidence/ui-field-map.txt).

## Not in scope (yet)

- Host serial ↔ TCP bridge / virtual COM
- Firmware upload / config flash
- WiFi / multi-dest (deferred; this device has no WiFi)
- WiFi and multi-dest (More Advanced) full mapping
- Flag bit labels for `0x6e` / Function Selection / Advanced Functions
