//! Desktop Device Manage GUI (egui) over the same UDP protocol as `vircom-cli`.

use eframe::egui::{self, Align, Color32, Layout, RichText, Stroke, Vec2};
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::Duration;
use vircom::discover::{
    self, format_mac, FoundDevice, RecordPatch, DEVICE_BAUD_TABLE, DEVICE_FUNCTION_BITS,
    DEVICE_MGMT_PORT, RS485_MULTI_HOST_NOTES,
};

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("vircom=info".parse().expect("directive")),
        )
        .with_target(false)
        .init();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([900.0, 600.0])
            .with_title(format!(
                "vircom v{} — Device Manage",
                env!("CARGO_PKG_VERSION")
            )),
        ..Default::default()
    };
    eframe::run_native(
        "vircom",
        options,
        Box::new(|cc| Ok(Box::new(VircomApp::new(cc)))),
    )
}

struct VircomApp {
    devices: Vec<FoundDevice>,
    selected: Option<usize>,
    form: SettingsForm,
    status: String,
    busy: bool,
    timeout_ms: u64,
    settle_ms: u64,
    tx: Sender<WorkerMsg>,
    rx: Receiver<UiMsg>,
}

enum WorkerMsg {
    Search { timeout_ms: u64 },
    Apply {
        timeout_ms: u64,
        settle_ms: u64,
        ip: Option<Ipv4Addr>,
        mac: Option<[u8; 6]>,
        patch: RecordPatch,
    },
}

enum UiMsg {
    SearchDone(Result<Vec<FoundDevice>, String>),
    ApplyDone(Result<FoundDevice, String>),
}

#[derive(Clone, Default)]
struct SettingsForm {
    name: String,
    key: String,
    firmware: String,
    mac: String,
    ip: String,
    mask: String,
    gateway: String,
    dns: String,
    dest_host: String,
    dest_ip: String,
    udp_group: String,
    local_port: String,
    dest_port: String,
    http_port: String,
    keepalive: String,
    reconnect: String,
    frame_len: String,
    interval_ms: String,
    send_param_min: String,
    ip_mode: u8,
    work_mode: u8,
    dest_mode: u8,
    transfer_protocol: u8,
    baud: u32,
    data_bits: u8,
    parity: u8,
    stop_bits: u8,
    flow: u8,
    rs485_multi_host: bool,
    rs485_wait_ms: String,
    rs485_conflict: bool,
    rs485_gateway: u8,
    rs485_idle_ms: String,
    /// Raw `0x68` capability flags (Function of the device).
    functions_flags: u8,
}

impl SettingsForm {
    fn from_device(d: &FoundDevice) -> Self {
        let r = &d.record;
        Self {
            name: r.name.clone().unwrap_or_default(),
            key: r.key.clone().unwrap_or_default(),
            firmware: r.firmware.clone().unwrap_or_default(),
            mac: r.mac.map(format_mac).unwrap_or_default(),
            ip: opt_ip(r.ip),
            mask: opt_ip(r.netmask),
            gateway: opt_ip(r.gateway),
            dns: opt_ip(r.dns),
            dest_host: r.dest_host_ascii.clone().unwrap_or_default(),
            dest_ip: opt_ip(r.dest_ip),
            udp_group: opt_ip(r.udp_group),
            local_port: opt_num(r.local_port),
            dest_port: opt_num(r.dest_port),
            http_port: opt_num(r.http_port),
            keepalive: opt_num(r.keepalive_s),
            reconnect: opt_num(r.reconnect_s),
            frame_len: opt_num(r.max_frame_len),
            interval_ms: opt_num(r.max_interval_ms),
            send_param_min: opt_num(r.send_param_min),
            ip_mode: r.ip_mode.unwrap_or(0),
            work_mode: r.work_mode.unwrap_or(0),
            dest_mode: r.dest_mode.unwrap_or(0),
            transfer_protocol: r.transfer_protocol.unwrap_or(0),
            baud: r.baud.unwrap_or(115_200),
            data_bits: r.data_bits.unwrap_or(8),
            parity: r.parity.unwrap_or(0),
            stop_bits: r.stop_bits.unwrap_or(1),
            flow: r.flow.unwrap_or(0),
            rs485_multi_host: r.rs485_multi_host.unwrap_or(false),
            rs485_wait_ms: opt_num(r.rs485_wait_ms),
            rs485_conflict: r.rs485_conflict.unwrap_or(false),
            rs485_gateway: r.rs485_gateway.unwrap_or(3),
            rs485_idle_ms: opt_num(r.rs485_idle_ms),
            functions_flags: r.flags_0x68.unwrap_or(0),
        }
    }

    fn to_patch(&self) -> Result<RecordPatch, String> {
        Ok(RecordPatch {
            ip: parse_ip_opt(&self.ip)?,
            netmask: parse_ip_opt(&self.mask)?,
            gateway: parse_ip_opt(&self.gateway)?,
            dest_ip: parse_ip_opt(&self.dest_ip)?,
            local_port: parse_u16_opt(&self.local_port)?,
            dest_port: parse_u16_opt(&self.dest_port)?,
            key: non_empty(&self.key),
            name: non_empty(&self.name),
            max_interval_ms: parse_u8_opt(&self.interval_ms)?,
            max_frame_len: parse_u16_opt(&self.frame_len)?,
            dns: parse_ip_opt(&self.dns)?,
            dest_host_ascii: non_empty(&self.dest_host),
            reconnect_s: parse_u8_opt(&self.reconnect)?,
            keepalive_s: parse_u8_opt(&self.keepalive)?,
            http_port: parse_u16_opt(&self.http_port)?,
            udp_group: parse_ip_opt(&self.udp_group)?,
            work_mode: Some(self.work_mode),
            baud: Some(self.baud),
            parity: Some(self.parity),
            ip_mode: Some(self.ip_mode),
            flow: Some(self.flow),
            dest_mode: Some(self.dest_mode),
            data_bits: Some(self.data_bits),
            transfer_protocol: Some(self.transfer_protocol),
            stop_bits: Some(self.stop_bits),
            rs485_idle_ms: parse_u8_opt(&self.rs485_idle_ms)?,
            rs485_multi_host: Some(u8::from(self.rs485_multi_host)),
            rs485_wait_ms: if self.rs485_multi_host {
                parse_u16_opt(&self.rs485_wait_ms)?
            } else {
                Some(0)
            },
            rs485_conflict: Some(u8::from(self.rs485_conflict)),
            rs485_gateway: Some(self.rs485_gateway),
            send_param_min: parse_u8_opt(&self.send_param_min)?,
        })
    }
}

impl VircomApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_theme(&cc.egui_ctx);
        let (job_tx, job_rx) = mpsc::channel::<WorkerMsg>();
        let (ui_tx, ui_rx) = mpsc::channel::<UiMsg>();
        thread::spawn(move || worker_loop(job_rx, ui_tx));
        Self {
            devices: Vec::new(),
            selected: None,
            form: SettingsForm::default(),
            status: format!("Ready — UDP broadcast :{DEVICE_MGMT_PORT}"),
            busy: false,
            timeout_ms: 2000,
            settle_ms: 2500,
            tx: job_tx,
            rx: ui_rx,
        }
    }

    fn poll_worker(&mut self) {
        loop {
            match self.rx.try_recv() {
                Ok(UiMsg::SearchDone(Ok(found))) => {
                    self.busy = false;
                    let n = found.len();
                    self.devices = found;
                    self.selected = if n == 1 { Some(0) } else { None };
                    if let Some(0) = self.selected {
                        self.form = SettingsForm::from_device(&self.devices[0]);
                    } else if self.selected.is_none() {
                        self.form = SettingsForm::default();
                    }
                    self.status = format!("Found {n} device(s)");
                }
                Ok(UiMsg::SearchDone(Err(e))) => {
                    self.busy = false;
                    self.status = format!("Search failed: {e}");
                }
                Ok(UiMsg::ApplyDone(Ok(dev))) => {
                    self.busy = false;
                    if let Some(i) = self.selected {
                        if i < self.devices.len() {
                            self.devices[i] = dev.clone();
                        }
                    }
                    self.form = SettingsForm::from_device(&dev);
                    self.status = "Modify Setting OK — values refreshed from device".into();
                }
                Ok(UiMsg::ApplyDone(Err(e))) => {
                    self.busy = false;
                    self.status = format!("Modify Setting failed: {e}");
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.busy = false;
                    self.status = "Background worker died".into();
                    break;
                }
            }
        }
    }

    fn start_search(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.status = "Searching…".into();
        let _ = self.tx.send(WorkerMsg::Search {
            timeout_ms: self.timeout_ms,
        });
    }

    fn start_apply(&mut self) {
        if self.busy {
            return;
        }
        let Some(i) = self.selected else {
            self.status = "Select a device first".into();
            return;
        };
        let Some(dev) = self.devices.get(i) else {
            return;
        };
        let patch = match self.form.to_patch() {
            Ok(p) => p,
            Err(e) => {
                self.status = format!("Invalid field: {e}");
                return;
            }
        };
        self.busy = true;
        self.status = "Sending Modify Setting…".into();
        let _ = self.tx.send(WorkerMsg::Apply {
            timeout_ms: self.timeout_ms,
            settle_ms: self.settle_ms,
            ip: dev.record.ip,
            mac: dev.record.mac,
            patch,
        });
    }

    fn select_device(&mut self, i: usize) {
        if i >= self.devices.len() {
            return;
        }
        self.selected = Some(i);
        self.form = SettingsForm::from_device(&self.devices[i]);
        self.status = format!(
            "Loaded {}",
            self.devices[i]
                .record
                .name
                .as_deref()
                .unwrap_or("(unnamed)")
        );
    }
}

impl eframe::App for VircomApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();
        if self.busy {
            ctx.request_repaint_after(Duration::from_millis(100));
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading(RichText::new("vircom").strong().size(22.0).color(ACCENT));
                ui.label(
                    RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                        .strong()
                        .size(16.0)
                        .color(ACCENT),
                );
                ui.label(RichText::new("Device Manage").color(MUTED).size(16.0));
            });
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                let search = ui.add_enabled(!self.busy, egui::Button::new("Search").min_size(Vec2::new(100.0, 28.0)));
                if search.clicked() {
                    self.start_search();
                }
                ui.add_enabled_ui(!self.busy, |ui| {
                    ui.label("timeout ms");
                    ui.add(egui::DragValue::new(&mut self.timeout_ms).range(200..=10_000).speed(50));
                    ui.label("settle ms");
                    ui.add(egui::DragValue::new(&mut self.settle_ms).range(500..=10_000).speed(50));
                });
                if self.busy {
                    ui.spinner();
                }
            });
            ui.add_space(4.0);
        });

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&self.status).color(if self.busy { ACCENT } else { Color32::from_rgb(40, 44, 52) }));
            });
        });

        egui::SidePanel::left("devices")
            .default_width(280.0)
            .min_width(220.0)
            .show(ctx, |ui| {
                ui.label(RichText::new("Devices").strong());
                ui.separator();
                let mut clicked = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if self.devices.is_empty() {
                        ui.label(RichText::new("No devices yet.\nClick Search.").color(MUTED));
                        return;
                    }
                    for (i, d) in self.devices.iter().enumerate() {
                        let selected = self.selected == Some(i);
                        let name = d.record.name.as_deref().unwrap_or("(no name)");
                        let ip = d
                            .record
                            .ip
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|| "-".into());
                        let mac = d
                            .record
                            .mac
                            .map(format_mac)
                            .unwrap_or_else(|| "-".into());
                        let label = format!("{name}\n{ip}\n{mac}");
                        let resp = ui.add_sized(
                            [ui.available_width(), 64.0],
                            egui::SelectableLabel::new(selected, label),
                        );
                        if resp.clicked() {
                            clicked = Some(i);
                        }
                    }
                });
                if let Some(i) = clicked {
                    self.select_device(i);
                }
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            if self.selected.is_none() {
                ui.centered_and_justified(|ui| {
                    ui.label(
                        RichText::new("Select a device to edit settings")
                            .color(MUTED)
                            .size(16.0),
                    );
                });
                return;
            }

            egui::TopBottomPanel::bottom("device_actions")
                .frame(
                    egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(8, 10))
                        .fill(ui.visuals().panel_fill),
                )
                .show_inside(ui, |ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let btn_size = Vec2::new(200.0, 32.0);
                        let apply = ui.add_enabled(
                            !self.busy,
                            egui::Button::new(
                                RichText::new("Write settings to device")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .min_size(btn_size)
                            .fill(ACCENT),
                        );
                        if apply.clicked() {
                            self.start_apply();
                        }
                        if ui
                            .add_enabled(
                                !self.busy,
                                egui::Button::new("Load settings from device").min_size(btn_size),
                            )
                            .clicked()
                        {
                            if let Some(i) = self.selected {
                                self.select_device(i);
                                self.start_search();
                            }
                        }
                    });
                });

            egui::ScrollArea::vertical()
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.add_enabled_ui(!self.busy, |ui| {
                        self.ui_settings(ui);
                    });
                    ui.add_space(8.0);
                });
        });
    }
}

impl VircomApp {
    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        group(ui, "Device info", |ui| {
            field_row(ui, "Dev Name", |ui| {
                grow_edit(ui, &mut self.form.name);
            });
            field_row(ui, "Key", |ui| { grow_edit(ui, &mut self.form.key); });
            field_row(ui, "Dev ID", |ui| {
                ui.add_enabled(false, egui::TextEdit::singleline(&mut self.form.mac).desired_width(ui.available_width()));
            });
            field_row(ui, "Firmware", |ui| {
                ui.add_enabled(
                    false,
                    egui::TextEdit::singleline(&mut self.form.firmware)
                        .desired_width(ui.available_width()),
                );
            });
        });

        group(ui, "Function of the device (capabilities)", |ui| {
            ui.label(
                RichText::new("Firmware-reported features (read-only)")
                    .color(MUTED)
                    .italics(),
            );
            ui.add_space(4.0);
            let flags = self.form.functions_flags;
            egui::Grid::new("cap_grid")
                .num_columns(2)
                .spacing([24.0, 4.0])
                .show(ui, |ui| {
                    for (i, (bit, name)) in DEVICE_FUNCTION_BITS.iter().enumerate() {
                        let mut checked = flags & (1 << bit) != 0;
                        ui.add_enabled(false, egui::Checkbox::new(&mut checked, *name));
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                    if DEVICE_FUNCTION_BITS.len() % 2 == 1 {
                        ui.end_row();
                    }
                });
            ui.add_space(2.0);
            ui.label(
                RichText::new(format!("0x68 = 0x{flags:02x}"))
                    .color(MUTED)
                    .small(),
            );
        });

        group(ui, "Network", |ui| {
            combo_u8(
                ui,
                "IP Mode",
                &mut self.form.ip_mode,
                &[(0, "Static"), (1, "DHCP")],
            );
            combo_u8(
                ui,
                "Work Mode",
                &mut self.form.work_mode,
                &[
                    (0, "TCP Server"),
                    (1, "TCP Client"),
                    (2, "UDP"),
                    (3, "UDP Group"),
                ],
            );
            field_row(ui, "IP Address", |ui| {
                grow_edit(ui, &mut self.form.ip);
            });
            field_row(ui, "Net Mask", |ui| {
                grow_edit(ui, &mut self.form.mask);
            });
            field_row(ui, "Gateway", |ui| {
                grow_edit(ui, &mut self.form.gateway);
            });
            field_row(ui, "Port", |ui| {
                grow_edit(ui, &mut self.form.local_port);
            });
            field_row(ui, "Dest. IP/Domain", |ui| {
                grow_edit(ui, &mut self.form.dest_host);
            });
            field_row(ui, "Dest. Port", |ui| {
                grow_edit(ui, &mut self.form.dest_port);
            });
            field_row(ui, "Dest IP (list)", |ui| {
                grow_edit(ui, &mut self.form.dest_ip);
            });
        });

        group(ui, "Serial", |ui| {
            let baud_labels: Vec<(u32, String)> = DEVICE_BAUD_TABLE
                .iter()
                .map(|(_, b)| (*b, b.to_string()))
                .collect();
            let pairs: Vec<(u32, &str)> = baud_labels
                .iter()
                .map(|(b, s)| (*b, s.as_str()))
                .collect();
            combo_u32(ui, "Baud Rate", &mut self.form.baud, &pairs);
            combo_u8(
                ui,
                "Data Bits",
                &mut self.form.data_bits,
                &[(8, "8"), (7, "7"), (6, "6"), (5, "5")],
            );
            combo_u8(
                ui,
                "Parity",
                &mut self.form.parity,
                &[
                    (0, "None"),
                    (1, "Odd"),
                    (2, "Even"),
                    (3, "Mark"),
                    (4, "Space"),
                ],
            );
            combo_u8(
                ui,
                "Stop Bits",
                &mut self.form.stop_bits,
                &[(1, "1"), (2, "2")],
            );
            combo_u8(
                ui,
                "Flow Control",
                &mut self.form.flow,
                &[
                    (0, "None"),
                    (1, "CTS/RTS"),
                    (2, "DSR/DTR"),
                    (3, "XON/XOFF"),
                ],
            );
        });

        group(ui, "Advanced", |ui| {
            field_row(ui, "DNS Server", |ui| {
                grow_edit(ui, &mut self.form.dns);
            });
            combo_u8(
                ui,
                "Dest. Mode",
                &mut self.form.dest_mode,
                &[(0, "Static"), (1, "Dynamic")],
            );
            combo_u8(
                ui,
                "Transfer Protocol",
                &mut self.form.transfer_protocol,
                &[(0, "None"), (1, "Modbus_TCP"), (2, "REAL_COM")],
            );
            field_row(ui, "Keep Alive (s)", |ui| {
                grow_edit(ui, &mut self.form.keepalive);
            });
            field_row(ui, "Reconnect (s)", |ui| {
                grow_edit(ui, &mut self.form.reconnect);
            });
            field_row(ui, "Http Port", |ui| {
                grow_edit(ui, &mut self.form.http_port);
            });
            field_row(ui, "UDP Group IP", |ui| {
                grow_edit(ui, &mut self.form.udp_group);
            });
            let restart = self
                .form
                .keepalive
                .parse::<u16>()
                .ok()
                .map(|k| k.saturating_mul(5));
            field_row(ui, "Restart for no data", |ui| {
                ui.label(match restart {
                    Some(s) => format!("every {s} s (= keepalive × 5)"),
                    None => "—".into(),
                });
            });
            field_row(ui, "Send param (min)", |ui| {
                grow_edit(ui, &mut self.form.send_param_min);
            });
        });

        group(ui, "Framing", |ui| {
            field_row(ui, "Max Frame Length", |ui| {
                grow_edit(ui, &mut self.form.frame_len);
            });
            field_row(ui, "Max Interval (ms)", |ui| {
                grow_edit(ui, &mut self.form.interval_ms);
            });
        });

        group(ui, "RS-485 multi-host", |ui| {
            combo_u8(
                ui,
                "Gateway Type",
                &mut self.form.rs485_gateway,
                &[
                    (0, "Auto query storage"),
                    (1, "Multi-host non-storage"),
                    (2, "Device Client & Slave"),
                    (3, "Simple Modbus TCP to RTU"),
                ],
            );
            ui.checkbox(
                &mut self.form.rs485_multi_host,
                "Enable RS485 Multi-Host",
            );
            let mh = self.form.rs485_multi_host;
            field_row(ui, "Wait (ms)", |ui| {
                ui.add_enabled(
                    mh,
                    egui::TextEdit::singleline(&mut self.form.rs485_wait_ms),
                );
            });
            ui.checkbox(
                &mut self.form.rs485_conflict,
                "Enable bus conflict detection",
            );
            field_row(ui, "Idle (ms)", |ui| {
                grow_edit(ui, &mut self.form.rs485_idle_ms);
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new(RS485_MULTI_HOST_NOTES)
                    .small()
                    .color(MUTED)
                    .weak(),
            );
        });
    }
}

fn worker_loop(rx: Receiver<WorkerMsg>, tx: Sender<UiMsg>) {
    while let Ok(msg) = rx.recv() {
        match msg {
            WorkerMsg::Search { timeout_ms } => {
                let res = discover::search(Duration::from_millis(timeout_ms))
                    .map_err(|e| e.to_string());
                let _ = tx.send(UiMsg::SearchDone(res));
            }
            WorkerMsg::Apply {
                timeout_ms,
                settle_ms,
                ip,
                mac,
                patch,
            } => {
                let res = discover::set_device(
                    Duration::from_millis(timeout_ms),
                    ip,
                    mac,
                    &patch,
                    Duration::from_millis(settle_ms),
                )
                .map_err(|e| e.to_string());
                let _ = tx.send(UiMsg::ApplyDone(res));
            }
        }
    }
}

const ACCENT: Color32 = Color32::from_rgb(20, 110, 130);
const MUTED: Color32 = Color32::from_rgb(110, 118, 128);
const PANEL: Color32 = Color32::from_rgb(245, 247, 249);
const BORDER: Color32 = Color32::from_rgb(210, 216, 222);

fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.window_fill = Color32::from_rgb(236, 239, 242);
    visuals.panel_fill = Color32::from_rgb(236, 239, 242);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(255, 255, 255);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(20, 110, 130, 60);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    ctx.set_visuals(visuals);
    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 6.0);
        style.spacing.button_padding = Vec2::new(10.0, 5.0);
    });
}

fn group(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    // Size the frame to the parent max width; expand content *inside* after margins
    // so stroke/padding do not clip on the right.
    let outer_w = ui.available_width();
    ui.allocate_ui_with_layout(
        Vec2::new(outer_w, 0.0),
        Layout::top_down(Align::Min),
        |ui| {
            egui::Frame::new()
                .fill(PANEL)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .corner_radius(4.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new(title).strong().color(ACCENT));
                    ui.add_space(4.0);
                    add(ui);
                });
        },
    );
    ui.add_space(8.0);
}

fn field_row(ui: &mut egui::Ui, label: &str, mut add: impl FnMut(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [140.0, ui.spacing().interact_size.y],
            egui::Label::new(label),
        );
        let rest = ui.available_width();
        ui.scope(|ui| {
            ui.set_min_width(rest);
            ui.set_max_width(rest);
            add(ui);
        });
    });
}


fn grow_edit(ui: &mut egui::Ui, text: &mut String) {
    ui.add(egui::TextEdit::singleline(text).desired_width(ui.available_width()));
}

fn combo_u8(ui: &mut egui::Ui, label: &str, value: &mut u8, options: &[(u8, &str)]) {
    field_row(ui, label, |ui| {
        let cur = options
            .iter()
            .find(|(v, _)| *v == *value)
            .map(|(_, s)| *s)
            .unwrap_or("?");
        let w = ui.available_width().max(160.0);
        egui::ComboBox::from_id_salt(label)
            .selected_text(cur)
            .width(w)
            .show_ui(ui, |ui| {
                for (v, name) in options {
                    ui.selectable_value(value, *v, *name);
                }
            });
    });
}

fn combo_u32(ui: &mut egui::Ui, label: &str, value: &mut u32, options: &[(u32, &str)]) {
    field_row(ui, label, |ui| {
        let cur = options
            .iter()
            .find(|(v, _)| *v == *value)
            .map(|(_, s)| *s)
            .unwrap_or("?");
        let w = ui.available_width().max(160.0);
        egui::ComboBox::from_id_salt(label)
            .selected_text(cur)
            .width(w)
            .show_ui(ui, |ui| {
                for (v, name) in options {
                    ui.selectable_value(value, *v, *name);
                }
            });
    });
}

fn opt_ip(v: Option<Ipv4Addr>) -> String {
    v.map(|ip| ip.to_string()).unwrap_or_default()
}

fn opt_num<T: ToString>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_default()
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn parse_ip_opt(s: &str) -> Result<Option<Ipv4Addr>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    t.parse::<Ipv4Addr>()
        .map(Some)
        .map_err(|_| format!("bad IPv4 '{s}'"))
}

fn parse_u8_opt(s: &str) -> Result<Option<u8>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    t.parse::<u8>()
        .map(Some)
        .map_err(|_| format!("bad u8 '{s}'"))
}

fn parse_u16_opt(s: &str) -> Result<Option<u16>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    t.parse::<u16>()
        .map(Some)
        .map_err(|_| format!("bad u16 '{s}'"))
}
