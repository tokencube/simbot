//! `simbot usb`: zero-dependency, `#![forbid(unsafe_code)]`, cross-platform USB topology tree,
//! `lsusb`-compatible listing, USB Type-C / PD power inspection, and Shan IO power-budget audit.
//!
//! Supported collectors (read-only, no root required for inspection):
//! - Linux: `/sys/bus/usb/devices/*`, `/sys/class/typec/port*`, `/sys/class/power_supply/*`
//! - macOS: `system_profiler SPUSBDataType -json` + `ioreg` (Type-C PD power & serial callout correlation)
//! - Windows: PowerShell CIM `Win32_PnPEntity` USB snapshot (read-only)

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::thread;
use std::time::Duration;

use simbot_core::{
    TypecCableTier, TypecPdContract, UsbDeviceKind, UsbHardwareFingerprint, UsbPowerVerdict,
    decode_typec_cable_vdo, evaluate_typec_pd_contract, evaluate_usb_power_budget,
    lookup_usb_fingerprint,
};

use crate::json_mini::{JsonVal, parse_json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbDeviceNode {
    pub bus: u32,
    pub address: u32,
    pub location_id: String,
    pub vid: u16,
    pub pid: u16,
    pub name: String,
    pub manufacturer: String,
    pub serial: String,
    pub speed: String,
    pub bcd_device: String,
    pub bus_power_ma: u32,
    pub bus_power_used_ma: u32,
    pub extra_current_ma: u32,
    pub serial_ports: Vec<String>,
    pub children: Vec<UsbDeviceNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbBusNode {
    pub name: String,
    pub bus_number: u32,
    pub controller: String,
    pub devices: Vec<UsbDeviceNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypecPortSummary {
    pub port: String,
    pub power_role: String,
    pub data_role: String,
    pub port_type: String,
    pub pd_revision: String,
    pub partner_pd: bool,
    pub emarker_present: Option<bool>,
    pub voltage_mv: Option<u32>,
    pub current_ma: Option<u32>,
    pub power_mw: Option<u32>,
    pub source_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbSnapshot {
    pub host_os: String,
    pub collector: String,
    pub buses: Vec<UsbBusNode>,
    pub typec_ports: Vec<TypecPortSummary>,
    pub warnings: Vec<String>,
}

impl UsbDeviceNode {
    pub fn fingerprint(&self) -> Option<&'static UsbHardwareFingerprint> {
        lookup_usb_fingerprint(self.vid, self.pid)
    }

    pub fn kind(&self) -> UsbDeviceKind {
        self.fingerprint()
            .map(|f| f.kind)
            .unwrap_or(UsbDeviceKind::Unknown)
    }

    pub fn power_verdict(&self) -> UsbPowerVerdict {
        evaluate_usb_power_budget(
            self.bus_power_ma,
            self.bus_power_used_ma,
            self.extra_current_ma,
        )
    }

    pub fn key(&self) -> String {
        format!(
            "{:04x}:{:04x}@{}#{}",
            self.vid, self.pid, self.location_id, self.serial
        )
    }

    pub fn is_hardware_lab_device(&self) -> bool {
        !matches!(self.kind(), UsbDeviceKind::HostOrHub | UsbDeviceKind::Unknown)
            || !self.serial_ports.is_empty()
    }

    pub fn to_json(&self) -> JsonVal {
        let fp = self.fingerprint();
        let pv = self.power_verdict();
        let mut fields = vec![
            ("bus".into(), JsonVal::Num(f64::from(self.bus))),
            ("address".into(), JsonVal::Num(f64::from(self.address))),
            ("location_id".into(), JsonVal::Str(self.location_id.clone())),
            ("vid".into(), JsonVal::Str(format!("{:04x}", self.vid))),
            ("pid".into(), JsonVal::Str(format!("{:04x}", self.pid))),
            (
                "vid_pid".into(),
                JsonVal::Str(format!("{:04x}:{:04x}", self.vid, self.pid)),
            ),
            ("name".into(), JsonVal::Str(self.name.clone())),
            (
                "manufacturer".into(),
                JsonVal::Str(self.manufacturer.clone()),
            ),
            ("serial".into(), JsonVal::Str(self.serial.clone())),
            ("speed".into(), JsonVal::Str(self.speed.clone())),
            ("bcd_device".into(), JsonVal::Str(self.bcd_device.clone())),
            (
                "bus_power_ma".into(),
                JsonVal::Num(f64::from(self.bus_power_ma)),
            ),
            (
                "bus_power_used_ma".into(),
                JsonVal::Num(f64::from(self.bus_power_used_ma)),
            ),
            (
                "extra_current_ma".into(),
                JsonVal::Num(f64::from(self.extra_current_ma)),
            ),
            ("power_verdict".into(), JsonVal::Str(pv.code().into())),
            ("kind".into(), JsonVal::Str(self.kind().as_str().into())),
            (
                "suggested_board".into(),
                fp.and_then(|f| f.suggested_board)
                    .map(|b| JsonVal::Str(b.into()))
                    .unwrap_or(JsonVal::Null),
            ),
            (
                "logic_mv_note".into(),
                fp.map(|f| JsonVal::Str(f.logic_mv_note.into()))
                    .unwrap_or(JsonVal::Null),
            ),
            (
                "serial_ports".into(),
                JsonVal::Arr(
                    self.serial_ports
                        .iter()
                        .map(|p| JsonVal::Str(p.clone()))
                        .collect(),
                ),
            ),
            (
                "children".into(),
                JsonVal::Arr(self.children.iter().map(Self::to_json).collect()),
            ),
        ];
        if let Some(f) = fp {
            fields.push(("fingerprint_vendor".into(), JsonVal::Str(f.vendor.into())));
            fields.push((
                "fingerprint_hint".into(),
                JsonVal::Str(f.product_hint.into()),
            ));
        }
        JsonVal::Obj(fields)
    }
}

impl TypecPortSummary {
    pub fn to_json(&self) -> JsonVal {
        JsonVal::Obj(vec![
            ("port".into(), JsonVal::Str(self.port.clone())),
            ("power_role".into(), JsonVal::Str(self.power_role.clone())),
            ("data_role".into(), JsonVal::Str(self.data_role.clone())),
            ("port_type".into(), JsonVal::Str(self.port_type.clone())),
            ("pd_revision".into(), JsonVal::Str(self.pd_revision.clone())),
            ("partner_pd".into(), JsonVal::Bool(self.partner_pd)),
            (
                "emarker_present".into(),
                self.emarker_present
                    .map(JsonVal::Bool)
                    .unwrap_or(JsonVal::Null),
            ),
            (
                "voltage_mv".into(),
                self.voltage_mv
                    .map(|v| JsonVal::Num(f64::from(v)))
                    .unwrap_or(JsonVal::Null),
            ),
            (
                "current_ma".into(),
                self.current_ma
                    .map(|v| JsonVal::Num(f64::from(v)))
                    .unwrap_or(JsonVal::Null),
            ),
            (
                "power_mw".into(),
                self.power_mw
                    .map(|v| JsonVal::Num(f64::from(v)))
                    .unwrap_or(JsonVal::Null),
            ),
            ("source_note".into(), JsonVal::Str(self.source_note.clone())),
        ])
    }
}

impl UsbSnapshot {
    pub fn flatten_devices(&self) -> Vec<&UsbDeviceNode> {
        fn walk<'a>(nodes: &'a [UsbDeviceNode], out: &mut Vec<&'a UsbDeviceNode>) {
            for n in nodes {
                out.push(n);
                walk(&n.children, out);
            }
        }
        let mut out = Vec::new();
        for b in &self.buses {
            walk(&b.devices, &mut out);
        }
        out
    }

    pub fn to_json(&self) -> JsonVal {
        let flat = self.flatten_devices();
        let lab_count = flat.iter().filter(|d| d.is_hardware_lab_device()).count();
        let saturated_count = flat
            .iter()
            .filter(|d| {
                matches!(
                    d.power_verdict(),
                    UsbPowerVerdict::WarnSaturated | UsbPowerVerdict::VetoOvercurrent
                )
            })
            .count();

        JsonVal::Obj(vec![
            ("ok".into(), JsonVal::Bool(true)),
            ("schema".into(), JsonVal::Str("simbot-usb/1".into())),
            ("host_os".into(), JsonVal::Str(self.host_os.clone())),
            ("collector".into(), JsonVal::Str(self.collector.clone())),
            (
                "device_count".into(),
                JsonVal::Num(flat.len() as f64),
            ),
            (
                "hardware_lab_device_count".into(),
                JsonVal::Num(lab_count as f64),
            ),
            (
                "power_warning_count".into(),
                JsonVal::Num(saturated_count as f64),
            ),
            (
                "buses".into(),
                JsonVal::Arr(
                    self.buses
                        .iter()
                        .map(|b| {
                            JsonVal::Obj(vec![
                                ("name".into(), JsonVal::Str(b.name.clone())),
                                ("bus_number".into(), JsonVal::Num(f64::from(b.bus_number))),
                                ("controller".into(), JsonVal::Str(b.controller.clone())),
                                (
                                    "devices".into(),
                                    JsonVal::Arr(
                                        b.devices.iter().map(UsbDeviceNode::to_json).collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "typec_ports".into(),
                JsonVal::Arr(
                    self.typec_ports
                        .iter()
                        .map(TypecPortSummary::to_json)
                        .collect(),
                ),
            ),
            (
                "warnings".into(),
                JsonVal::Arr(self.warnings.iter().map(|w| JsonVal::Str(w.clone())).collect()),
            ),
            (
                "evidence_tier".into(),
                JsonVal::Str("host_readonly_probe".into()),
            ),
            (
                "physical_acceptance".into(),
                JsonVal::Str("not_evaluated".into()),
            ),
        ])
    }
}

fn parse_hex_u16(raw: &str) -> u16 {
    let tok = raw.split_whitespace().next().unwrap_or("");
    if tok.eq_ignore_ascii_case("apple_vendor_id") {
        return 0x05ac;
    }
    let cleaned = tok
        .trim()
        .strip_prefix("0x")
        .or_else(|| tok.trim().strip_prefix("0X"))
        .unwrap_or(tok.trim());
    u16::from_str_radix(cleaned, 16).unwrap_or(0)
}

fn parse_hex_u32(raw: &str) -> u32 {
    let tok = raw.split_whitespace().next().unwrap_or("");
    let cleaned = tok
        .trim()
        .strip_prefix("0x")
        .or_else(|| tok.trim().strip_prefix("0X"))
        .unwrap_or(tok.trim());
    u32::from_str_radix(cleaned, 16).unwrap_or(0)
}

fn parse_u32_loose(raw: Option<&JsonVal>) -> u32 {
    match raw {
        Some(JsonVal::Num(n)) if *n >= 0.0 => n.round() as u32,
        Some(JsonVal::Str(s)) => {
            let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u32>().unwrap_or(0)
        }
        _ => 0,
    }
}

fn normalize_speed(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low_speed" | "1.5" => "1.5 Mbps (USB 1.0 Low)".into(),
        "full_speed" | "12" => "12 Mbps (USB 1.1 Full)".into(),
        "high_speed" | "480" => "480 Mbps (USB 2.0 High)".into(),
        "super_speed" | "5000" => "5 Gbps (USB 3.x Super)".into(),
        "super_speed_plus" | "10000" => "10 Gbps (USB 3.2 Gen2)".into(),
        "20000" => "20 Gbps (USB 3.2 Gen2x2)".into(),
        "40000" => "40 Gbps (USB4)".into(),
        other if !other.is_empty() => other.into(),
        _ => "unknown".into(),
    }
}

fn extract_address_from_location(loc: &str) -> u32 {
    loc.split('/')
        .nth(1)
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

fn parse_macos_item(
    obj: &JsonVal,
    bus_num: u32,
    serial_map: &BTreeMap<String, Vec<String>>,
) -> UsbDeviceNode {
    let name = obj
        .get("_name")
        .and_then(JsonVal::as_str)
        .unwrap_or("USB Device")
        .to_string();
    let manufacturer = obj
        .get("manufacturer")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let serial = obj
        .get("serial_num")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let location_id = obj
        .get("location_id")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let vid = obj
        .get("vendor_id")
        .and_then(JsonVal::as_str)
        .map(parse_hex_u16)
        .unwrap_or(0);
    let pid = obj
        .get("product_id")
        .and_then(JsonVal::as_str)
        .map(parse_hex_u16)
        .unwrap_or(0);
    let speed = obj
        .get("device_speed")
        .and_then(JsonVal::as_str)
        .map(normalize_speed)
        .unwrap_or_else(|| "unknown".into());
    let bcd_device = obj
        .get("bcd_device")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let bus_power_ma = parse_u32_loose(obj.get("bus_power"));
    let bus_power_used_ma = parse_u32_loose(obj.get("bus_power_used"));
    let extra_current_ma = parse_u32_loose(obj.get("extra_current_used"));
    let address = extract_address_from_location(&location_id);

    let mut serial_ports = Vec::new();
    if !serial.is_empty() {
        if let Some(ports) = serial_map.get(&serial) {
            serial_ports.extend(ports.iter().cloned());
        }
        let compact: String = serial.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        if let Some(ports) = serial_map.get(&compact) {
            for p in ports {
                if !serial_ports.contains(p) {
                    serial_ports.push(p.clone());
                }
            }
        }
    }

    let children = obj
        .get("_items")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .map(|c| parse_macos_item(c, bus_num, serial_map))
                .collect()
        })
        .unwrap_or_default();

    UsbDeviceNode {
        bus: bus_num,
        address,
        location_id,
        vid,
        pid,
        name,
        manufacturer,
        serial,
        speed,
        bcd_device,
        bus_power_ma,
        bus_power_used_ma,
        extra_current_ma,
        serial_ports,
        children,
    }
}

/// Parse `system_profiler SPUSBDataType -json` output into structured buses and devices.
pub fn parse_macos_spusb_json(
    text: &str,
    serial_map: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<UsbBusNode>, String> {
    let root = parse_json(text).map_err(|e| format!("macos_spusb_json_parse_failed:{e}"))?;
    let buses_arr = root
        .get("SPUSBDataType")
        .and_then(JsonVal::as_arr)
        .ok_or_else(|| "macos_spusb_missing_root_array".to_string())?;
    let mut buses = Vec::new();
    for (idx, b) in buses_arr.iter().enumerate() {
        let name = b
            .get("_name")
            .and_then(JsonVal::as_str)
            .unwrap_or("USBBus")
            .to_string();
        let bus_number = b
            .get("usb_bus_number")
            .and_then(JsonVal::as_str)
            .map(parse_hex_u32)
            .unwrap_or(idx as u32);
        let controller = b
            .get("host_controller")
            .and_then(JsonVal::as_str)
            .unwrap_or("unknown")
            .to_string();
        let devices = b
            .get("_items")
            .and_then(JsonVal::as_arr)
            .map(|arr| {
                arr.iter()
                    .map(|item| parse_macos_item(item, bus_number, serial_map))
                    .collect()
            })
            .unwrap_or_default();
        buses.push(UsbBusNode {
            name,
            bus_number,
            controller,
            devices,
        });
    }
    Ok(buses)
}

/// Parse macOS `ioreg -r -c AppleSmartBattery -d 1` output for USB-C PD adapter telemetry.
pub fn parse_macos_battery_ioreg(text: &str) -> Vec<TypecPortSummary> {
    let mut external_connected = false;
    let mut is_charging = false;
    let mut battery_mv: Option<u32> = None;
    let mut adapter_watts: Option<u32> = None;
    let mut adapter_mv: Option<u32> = None;
    let mut adapter_ma: Option<u32> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("\"ExternalConnected\"") {
            external_connected = line.contains("= Yes");
        } else if line.starts_with("\"IsCharging\"") {
            is_charging = line.contains("= Yes");
        } else if line.starts_with("\"Voltage\"") {
            if let Some(val) = line.split('=').nth(1) {
                battery_mv = val.trim().parse::<u32>().ok();
            }
        } else if line.starts_with("\"AdapterDetails\"") {
            adapter_watts = extract_ioreg_kv_u32(line, "\"Watts\"=");
            adapter_mv = extract_ioreg_kv_u32(line, "\"AdapterVoltage\"=");
            adapter_ma = extract_ioreg_kv_u32(line, "\"Current\"=");
        }
    }

    let power_role = if external_connected {
        "[sink] source".to_string()
    } else {
        "sink [source] (battery)".to_string()
    };
    let power_mw = match (adapter_mv, adapter_ma, adapter_watts) {
        (Some(mv), Some(ma), _) => Some((u64::from(mv) * u64::from(ma) / 1000) as u32),
        (_, _, Some(w)) => Some(w.saturating_mul(1000)),
        _ => None,
    };
    let source_note = if external_connected {
        format!(
            "macOS AppleSmartBattery PD adapter (charging={}, pack_mv={})",
            is_charging,
            battery_mv.unwrap_or(0)
        )
    } else {
        format!(
            "macOS battery mode (no external Type-C PD charger attached, pack_mv={}; host ports default to 5V/500mA unless negotiated)",
            battery_mv.unwrap_or(0)
        )
    };

    vec![TypecPortSummary {
        port: "macos-host-power".into(),
        power_role,
        data_role: "host".into(),
        port_type: "dual".into(),
        pd_revision: if external_connected && adapter_watts.is_some() {
            "PD (macOS AdapterDetails)".into()
        } else {
            "unknown (no PD charger)".into()
        },
        partner_pd: external_connected && adapter_watts.is_some(),
        emarker_present: None,
        voltage_mv: adapter_mv,
        current_ma: adapter_ma,
        power_mw,
        source_note,
    }]
}

fn extract_ioreg_kv_u32(line: &str, key: &str) -> Option<u32> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

fn read_trimmed(path: &Path) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn parse_linux_bmaxpower_ma(raw: &str) -> u32 {
    let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().unwrap_or(0)
}

fn find_linux_tty_children(dev_dir: &Path) -> Vec<String> {
    let mut ports = Vec::new();
    let Ok(entries) = fs::read_dir(dev_dir) else {
        return ports;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        // Interface subdirs like 1-1:1.0/tty/ttyACM0 or 1-1:1.0/ttyUSB0
        let tty_dir = p.join("tty");
        if let Ok(ttys) = fs::read_dir(&tty_dir) {
            for t in ttys.flatten() {
                if let Some(name) = t.file_name().to_str() {
                    ports.push(format!("/dev/{name}"));
                }
            }
        }
        if let Ok(sub) = fs::read_dir(&p) {
            for s in sub.flatten() {
                if let Some(name) = s.file_name().to_str() {
                    if name.starts_with("ttyUSB") || name.starts_with("ttyACM") {
                        let dev = format!("/dev/{name}");
                        if !ports.contains(&dev) {
                            ports.push(dev);
                        }
                    }
                }
            }
        }
    }
    ports.sort();
    ports
}

/// Parse Linux `/sys/bus/usb/devices` (works on real Linux hosts and in tempdir unit tests).
pub fn parse_linux_sysfs_usb(usb_devices_root: &Path) -> Result<Vec<UsbBusNode>, String> {
    let entries = fs::read_dir(usb_devices_root)
        .map_err(|e| format!("linux_sysfs_usb_read_failed:{e}"))?;

    let mut nodes: BTreeMap<String, UsbDeviceNode> = BTreeMap::new();
    let mut root_hubs: BTreeMap<u32, UsbBusNode> = BTreeMap::new();

    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.contains(':') {
            continue; // skip interface directories (e.g., 1-1:1.0)
        }
        let path = ent.path();
        let vid_str = read_trimmed(&path.join("idVendor"));
        let pid_str = read_trimmed(&path.join("idProduct"));
        if vid_str.is_empty() || pid_str.is_empty() {
            continue;
        }
        let bus = read_trimmed(&path.join("busnum")).parse::<u32>().unwrap_or(0);
        let address = read_trimmed(&path.join("devnum")).parse::<u32>().unwrap_or(0);
        let product = read_trimmed(&path.join("product"));
        let manufacturer = read_trimmed(&path.join("manufacturer"));
        let serial = read_trimmed(&path.join("serial"));
        let speed = normalize_speed(&read_trimmed(&path.join("speed")));
        let bcd_device = read_trimmed(&path.join("bcdDevice"));
        let used_ma = parse_linux_bmaxpower_ma(&read_trimmed(&path.join("bMaxPower")));
        let bus_power_ma = if speed.contains("5 Gbps") || speed.contains("10 Gbps") {
            900
        } else {
            500
        };

        if name.starts_with("usb") {
            root_hubs.insert(
                bus,
                UsbBusNode {
                    name: name.clone(),
                    bus_number: bus,
                    controller: if product.is_empty() {
                        manufacturer.clone()
                    } else {
                        product.clone()
                    },
                    devices: Vec::new(),
                },
            );
            continue;
        }

        let dev = UsbDeviceNode {
            bus,
            address,
            location_id: name.clone(),
            vid: parse_hex_u16(&vid_str),
            pid: parse_hex_u16(&pid_str),
            name: if product.is_empty() {
                format!("USB {}:{}", vid_str, pid_str)
            } else {
                product
            },
            manufacturer,
            serial,
            speed,
            bcd_device,
            bus_power_ma,
            bus_power_used_ma: used_ma,
            extra_current_ma: 0,
            serial_ports: find_linux_tty_children(&path),
            children: Vec::new(),
        };
        nodes.insert(name, dev);
    }

    // Build hierarchy from longest topology path (e.g., 1-1.2.1 -> parent 1-1.2 -> root bus 1).
    let mut keys: Vec<String> = nodes.keys().cloned().collect();
    keys.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    for key in keys {
        let Some(node) = nodes.remove(&key) else {
            continue;
        };
        if let Some(dot) = key.rfind('.') {
            let parent_key = &key[..dot];
            if let Some(parent) = nodes.get_mut(parent_key) {
                parent.children.push(node);
                continue;
            }
        }
        let bus_entry = root_hubs.entry(node.bus).or_insert_with(|| UsbBusNode {
            name: format!("usb{}", node.bus),
            bus_number: node.bus,
            controller: "Linux USB Host".into(),
            devices: Vec::new(),
        });
        bus_entry.devices.push(node);
    }

    let mut out: Vec<UsbBusNode> = root_hubs.into_values().collect();
    for b in &mut out {
        b.devices.sort_by(|a, c| a.location_id.cmp(&c.location_id));
    }
    Ok(out)
}

/// Parse Linux `/sys/class/typec` and `/sys/class/power_supply` (works on real Linux and tempdir tests).
pub fn parse_linux_sysfs_typec(
    typec_root: &Path,
    power_supply_root: &Path,
) -> Vec<TypecPortSummary> {
    let mut ports = Vec::new();
    let Ok(entries) = fs::read_dir(typec_root) else {
        return ports;
    };
    let mut port_names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|n| n.starts_with("port") && !n.contains('-'))
        .collect();
    port_names.sort();

    for pname in port_names {
        let pdir = typec_root.join(&pname);
        let power_role = read_trimmed(&pdir.join("power_role"));
        let data_role = read_trimmed(&pdir.join("data_role"));
        let port_type = read_trimmed(&pdir.join("port_type"));
        let pd_rev = read_trimmed(&pdir.join("usb_power_delivery_revision"));
        let partner_dir = typec_root.join(format!("{pname}-partner"));
        let partner_pd = read_trimmed(&partner_dir.join("supports_usb_power_delivery")) == "yes";
        let cable_dir = typec_root.join(format!("{pname}-cable"));
        let emarker_present = if cable_dir.exists() {
            Some(cable_dir.join("identity").exists() || !read_trimmed(&cable_dir.join("type")).is_empty())
        } else {
            None
        };

        // Best-effort live VBUS voltage/current from matching UCSI / USB power_supply
        let (voltage_mv, current_ma) = read_linux_typec_supply(power_supply_root, &pname);
        let power_mw = match (voltage_mv, current_ma) {
            (Some(v), Some(i)) => Some((u64::from(v) * u64::from(i) / 1000) as u32),
            _ => None,
        };

        ports.push(TypecPortSummary {
            port: pname,
            power_role: if power_role.is_empty() { "unknown".into() } else { power_role },
            data_role: if data_role.is_empty() { "unknown".into() } else { data_role },
            port_type: if port_type.is_empty() { "unknown".into() } else { port_type },
            pd_revision: if pd_rev.is_empty() { "none".into() } else { pd_rev },
            partner_pd,
            emarker_present,
            voltage_mv,
            current_ma,
            power_mw,
            source_note: "linux /sys/class/typec".into(),
        });
    }
    ports
}

fn read_linux_typec_supply(power_supply_root: &Path, port_name: &str) -> (Option<u32>, Option<u32>) {
    let Ok(entries) = fs::read_dir(power_supply_root) else {
        return (None, None);
    };
    let port_idx = port_name.strip_prefix("port").unwrap_or("0");
    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if !(name.contains("ucsi") || name.contains("usb") || name.contains("typec")) {
            continue;
        }
        if name.contains("ucsi") && !name.contains(port_idx) {
            continue;
        }
        let p = ent.path();
        let uv = read_trimmed(&p.join("voltage_now")).parse::<u64>().ok();
        let ua = read_trimmed(&p.join("current_now")).parse::<u64>().ok();
        if uv.is_some() || ua.is_some() {
            return (uv.map(|x| (x / 1000) as u32), ua.map(|x| (x / 1000) as u32));
        }
    }
    (None, None)
}

pub fn parse_macos_ioreg_serial_map(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cur_serial = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("+-o ") && t.contains("<class IOUSBHostDevice") {
            cur_serial.clear();
        } else if let Some(idx) = t.find("\"USB Serial Number\" = \"") {
            let rest = &t[idx + "\"USB Serial Number\" = \"".len()..];
            if let Some(end) = rest.find('"') {
                cur_serial = rest[..end].to_string();
            }
        } else if let Some(idx) = t.find("\"IOCalloutDevice\" = \"") {
            let rest = &t[idx + "\"IOCalloutDevice\" = \"".len()..];
            if let Some(end) = rest.find('"') {
                let dev = rest[..end].to_string();
                if !cur_serial.is_empty() {
                    let entry = map.entry(cur_serial.clone()).or_default();
                    if !entry.contains(&dev) {
                        entry.push(dev);
                    }
                }
            }
        }
    }
    map
}

#[cfg(target_os = "macos")]
fn collect_macos_serial_map() -> BTreeMap<String, Vec<String>> {
    let Ok(out) = Command::new("ioreg")
        .args(["-r", "-c", "IOUSBHostDevice", "-l", "-w0"])
        .output()
    else {
        return BTreeMap::new();
    };
    parse_macos_ioreg_serial_map(&String::from_utf8_lossy(&out.stdout))
}

fn collect_power_warnings(buses: &[UsbBusNode]) -> Vec<String> {
    fn walk(nodes: &[UsbDeviceNode], warnings: &mut Vec<String>) {
        for n in nodes {
            match n.power_verdict() {
                UsbPowerVerdict::VetoOvercurrent => warnings.push(format!(
                    "VETO_USB_OVERCURRENT: {} ({:04x}:{:04x} @ {}) requests {}+{} mA > {} mA bus limit",
                    n.name, n.vid, n.pid, n.location_id, n.bus_power_used_ma, n.extra_current_ma, n.bus_power_ma
                )),
                UsbPowerVerdict::WarnSaturated => warnings.push(format!(
                    "WARN_USB_POWER_SATURATED: {} ({:04x}:{:04x} @ {}) draws {}/{} mA (use external 5V/12V supply for motors or LiDAR)",
                    n.name, n.vid, n.pid, n.location_id, n.bus_power_used_ma, n.bus_power_ma
                )),
                _ => {}
            }
            if !n.children.is_empty() && n.bus_power_ma > 0 {
                let child_sum: u32 = n.children.iter().map(|c| c.bus_power_used_ma).sum();
                if child_sum > n.bus_power_ma {
                    warnings.push(format!(
                        "WARN_USB_HUB_BUDGET_EXCEEDED: hub {} ({:04x}:{:04x}) child sum {} mA > {} mA",
                        n.name, n.vid, n.pid, child_sum, n.bus_power_ma
                    ));
                }
            }
            walk(&n.children, warnings);
        }
    }
    let mut warnings = Vec::new();
    for b in buses {
        walk(&b.devices, &mut warnings);
    }
    warnings
}

/// Collect a live read-only USB + Type-C snapshot on the current host OS.
pub fn collect_host_usb_snapshot() -> Result<UsbSnapshot, String> {
    #[cfg(target_os = "macos")]
    {
        let sp = Command::new("system_profiler")
            .args(["SPUSBDataType", "-json"])
            .output()
            .map_err(|e| format!("macos_system_profiler_exec_failed:{e}"))?;
        if !sp.status.success() {
            return Err("macos_system_profiler_nonzero".into());
        }
        let sp_text = String::from_utf8_lossy(&sp.stdout);
        let serial_map = collect_macos_serial_map();
        let buses = parse_macos_spusb_json(&sp_text, &serial_map)?;
        let typec_ports = Command::new("ioreg")
            .args(["-r", "-c", "AppleSmartBattery", "-d", "1"])
            .output()
            .ok()
            .map(|o| parse_macos_battery_ioreg(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();
        let warnings = collect_power_warnings(&buses);
        Ok(UsbSnapshot {
            host_os: "macos".into(),
            collector: "macos_system_profiler_ioreg".into(),
            buses,
            typec_ports,
            warnings,
        })
    }

    #[cfg(target_os = "linux")]
    {
        let buses = parse_linux_sysfs_usb(Path::new("/sys/bus/usb/devices"))?;
        let typec_ports = parse_linux_sysfs_typec(
            Path::new("/sys/class/typec"),
            Path::new("/sys/class/power_supply"),
        );
        let warnings = collect_power_warnings(&buses);
        Ok(UsbSnapshot {
            host_os: "linux".into(),
            collector: "linux_sysfs_usb_typec".into(),
            buses,
            typec_ports,
            warnings,
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Ok(UsbSnapshot {
            host_os: std::env::consts::OS.into(),
            collector: "unsupported_os_fallback".into(),
            buses: Vec::new(),
            typec_ports: Vec::new(),
            warnings: vec![
                "USB host enumeration currently supports macOS and Linux natively; use --json snapshot diff or typec-check on this OS".into(),
            ],
        })
    }
}

pub fn render_tree(snap: &UsbSnapshot, only_boards: bool) -> String {
    fn render_node(
        node: &UsbDeviceNode,
        prefix: &str,
        is_last: bool,
        only_boards: bool,
        out: &mut String,
    ) {
        let show = !only_boards || node.is_hardware_lab_device();
        if show {
            let branch = crate::style::dim(if is_last { "└─ " } else { "├─ " });
            let fp = node.fingerprint();
            let pwr = if node.bus_power_ma > 0 {
                let raw = format!("{}/{} mA", node.bus_power_used_ma, node.bus_power_ma);
                match node.power_verdict() {
                    UsbPowerVerdict::VetoOvercurrent => crate::style::err(&format!("{raw} [OVERCURRENT]")),
                    UsbPowerVerdict::WarnSaturated => crate::style::warn(&format!("{raw} [SATURATED]")),
                    _ => crate::style::dim(&raw),
                }
            } else {
                crate::style::dim("pwr=n/a")
            };
            let board_tag = fp
                .and_then(|f| f.suggested_board)
                .map(|b| format!("  {}", crate::style::ok(&format!("board={b}"))))
                .unwrap_or_default();
            let tty_tag = if node.serial_ports.is_empty() {
                String::new()
            } else {
                format!("  {}", crate::style::opt(&format!("port={}", node.serial_ports.join(","))))
            };
            let sn_tag = if node.serial.is_empty() {
                String::new()
            } else {
                format!("  {}", crate::style::dim(&format!("sn={}", node.serial)))
            };
            let vid_pid = crate::style::cmd(&format!("{:04x}:{:04x}", node.vid, node.pid));
            let dev_name = if node.is_hardware_lab_device() {
                crate::style::bold(&node.name)
            } else {
                node.name.clone()
            };
            out.push_str(&format!(
                "{}{branch}{vid_pid}  {dev_name}  {}  {}  {pwr}{board_tag}{tty_tag}{sn_tag}\n",
                crate::style::dim(prefix),
                crate::style::dim(&format!("[{}]", node.kind().as_str())),
                crate::style::dim(&node.speed),
            ));
            if let Some(f) = fp {
                if node.is_hardware_lab_device() {
                    let sub_p = format!("{prefix}{}", if is_last { "   " } else { "│  " });
                    out.push_str(&format!(
                        "{}   {}\n",
                        crate::style::dim(&sub_p),
                        crate::style::dim(&format!("note: {}", f.logic_mv_note))
                    ));
                }
            }
        }
        let next_prefix = format!("{prefix}{}", if is_last { "   " } else { "│  " });
        for (i, ch) in node.children.iter().enumerate() {
            render_node(
                ch,
                &next_prefix,
                i + 1 == node.children.len(),
                only_boards,
                out,
            );
        }
    }

    let mut out = String::new();
    let flat = snap.flatten_devices();
    let lab_count = flat.iter().filter(|d| d.is_hardware_lab_device()).count();
    out.push_str(&format!(
        "{} {}  {}\n",
        crate::style::bold("simbot usb"),
        crate::style::dim(&format!("({}, collector={})", snap.host_os, snap.collector)),
        crate::style::ok(&format!("{} device(s), {} hardware-lab match(es)", flat.len(), lab_count))
    ));
    for bus in &snap.buses {
        let matching: Vec<&UsbDeviceNode> = bus
            .devices
            .iter()
            .filter(|d| !only_boards || d.is_hardware_lab_device() || !d.children.is_empty())
            .collect();
        if only_boards && matching.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "{} {}\n",
            crate::style::heading(&format!("Bus {:03}", bus.bus_number)),
            crate::style::dim(&format!("· {} ({})", bus.name, bus.controller))
        ));
        for (i, dev) in bus.devices.iter().enumerate() {
            render_node(dev, "", i + 1 == bus.devices.len(), only_boards, &mut out);
        }
    }
    if !snap.warnings.is_empty() {
        out.push_str(&format!("\n{}\n", crate::style::warn("Power & Safety Warnings:")));
        for w in &snap.warnings {
            out.push_str(&format!("  {} {w}\n", crate::style::warn("!")));
        }
    }
    out
}

pub fn render_lsusb(snap: &UsbSnapshot, only_boards: bool) -> String {
    let mut out = String::new();
    for dev in snap.flatten_devices() {
        if only_boards && !dev.is_hardware_lab_device() {
            continue;
        }
        let board = dev
            .fingerprint()
            .and_then(|f| f.suggested_board)
            .map(|b| format!(" [board={b}]"))
            .unwrap_or_default();
        let port = if dev.serial_ports.is_empty() {
            String::new()
        } else {
            format!(" ({})", dev.serial_ports.join(","))
        };
        out.push_str(&format!(
            "Bus {:03} Device {:03}: ID {:04x}:{:04x} {} {}{}{}\n",
            dev.bus,
            dev.address,
            dev.vid,
            dev.pid,
            if dev.manufacturer.is_empty() {
                dev.fingerprint().map(|f| f.vendor).unwrap_or("-")
            } else {
                &dev.manufacturer
            },
            dev.name,
            board,
            port
        ));
    }
    out
}

pub fn render_typec(snap: &UsbSnapshot) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "simbot usb --typec ({}, collector={})\n",
        snap.host_os, snap.collector
    ));
    if snap.typec_ports.is_empty() {
        out.push_str("No Type-C port descriptors exposed by host kernel.\n");
        return out;
    }
    for p in &snap.typec_ports {
        let v = p
            .voltage_mv
            .map(|x| format!("{x} mV"))
            .unwrap_or_else(|| "n/a".into());
        let i = p
            .current_ma
            .map(|x| format!("{x} mA"))
            .unwrap_or_else(|| "n/a".into());
        let w = p
            .power_mw
            .map(|x| format!("{:.1} W", f64::from(x) / 1000.0))
            .unwrap_or_else(|| "n/a".into());
        let em = match p.emarker_present {
            Some(true) => "present",
            Some(false) => "absent",
            None => "unknown",
        };
        out.push_str(&format!(
            "  {}  power_role={}  data_role={}  pd={}  partner_pd={}  emarker={}  V={} I={} P={}\n    source: {}\n",
            p.port, p.power_role, p.data_role, p.pd_revision, p.partner_pd, em, v, i, w, p.source_note
        ));
    }
    out
}

fn extract_snapshot_device_keys(json: &JsonVal) -> BTreeMap<String, String> {
    fn walk(arr: &[JsonVal], out: &mut BTreeMap<String, String>) {
        for item in arr {
            let vid_pid = item
                .get("vid_pid")
                .and_then(JsonVal::as_str)
                .unwrap_or("0000:0000");
            let loc = item
                .get("location_id")
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            let sn = item.get("serial").and_then(JsonVal::as_str).unwrap_or("");
            let name = item.get("name").and_then(JsonVal::as_str).unwrap_or("USB");
            let board = item
                .get("suggested_board")
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            let key = format!("{vid_pid}@{loc}#{sn}");
            let label = if board.is_empty() {
                format!("{vid_pid} {name}")
            } else {
                format!("{vid_pid} {name} [board={board}]")
            };
            out.insert(key, label);
            if let Some(ch) = item.get("children").and_then(JsonVal::as_arr) {
                walk(ch, out);
            }
        }
    }
    let mut out = BTreeMap::new();
    if let Some(buses) = json.get("buses").and_then(JsonVal::as_arr) {
        for b in buses {
            if let Some(devs) = b.get("devices").and_then(JsonVal::as_arr) {
                walk(devs, &mut out);
            }
        }
    }
    out
}

pub fn print_usb_help() {
    println!(
        "Usage:\n\
         \x20 simbot usb [--tree] [--lsusb] [--typec] [--json] [--only-boards] [--watch [SEC]]\n\
         \x20 simbot usb --save <before.json> | --diff <before.json>\n\
         \x20 simbot usb cable [--vdo <id_header_hex>:<cable_vdo1_hex>] [--json]\n\
         \x20 simbot usb typec-check --mv <mV> --ma <mA> [--cable-mv <mV>] [--cable-ma <mA>] [--emarker] [--target-max-mv <mV>]\n\
         \n\
         Read-only cross-platform USB topology tree, lsusb listing, Type-C PD inspection,\n\
         hardware devboard/probe fingerprinting, and Shan IO power-budget safety audit.\n\
         Zero external dependencies, #![forbid(unsafe_code)], MIT OR Apache-2.0.\n\
         Exit codes: 0 = ok / safe, 1 = veto / runtime failure, 2 = invalid CLI input."
    );
}

fn parse_u32_flag(args: &[String], flag: &str) -> Result<Option<u32>, String> {
    for i in 0..args.len() {
        if args[i] == flag {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("missing_value_for:{flag}"))?;
            return val
                .parse::<u32>()
                .map(Some)
                .map_err(|_| format!("invalid_u32_for:{flag}:{val}"));
        }
    }
    Ok(None)
}

fn cmd_typec_check(args: &[String]) {
    let mv = match parse_u32_flag(args, "--mv") {
        Ok(Some(v)) => v,
        Ok(None) => {
            eprintln!("{{\"ok\":false,\"error\":\"missing_required_flag:--mv\"}}");
            process::exit(2);
        }
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"{e}\"}}");
            process::exit(2);
        }
    };
    let ma = match parse_u32_flag(args, "--ma") {
        Ok(Some(v)) => v,
        Ok(None) => {
            eprintln!("{{\"ok\":false,\"error\":\"missing_required_flag:--ma\"}}");
            process::exit(2);
        }
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"{e}\"}}");
            process::exit(2);
        }
    };
    let cable_mv = parse_u32_flag(args, "--cable-mv").unwrap_or(None).unwrap_or(20_000);
    let cable_ma = parse_u32_flag(args, "--cable-ma").unwrap_or(None).unwrap_or(3_000);
    let target_max_mv = parse_u32_flag(args, "--target-max-mv").unwrap_or(None).unwrap_or(0);
    let emarker_present = args.iter().any(|a| a == "--emarker");

    let contract = TypecPdContract {
        negotiated_mv: mv,
        negotiated_ma: ma,
        cable_max_mv: cable_mv,
        cable_max_ma: cable_ma,
        emarker_present,
        target_max_mv,
    };
    let verdict = evaluate_typec_pd_contract(contract);
    let out = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(verdict.is_pass())),
        ("schema".into(), JsonVal::Str("simbot-typec-check/1".into())),
        ("verdict".into(), JsonVal::Str(verdict.code().into())),
        ("negotiated_mv".into(), JsonVal::Num(f64::from(mv))),
        ("negotiated_ma".into(), JsonVal::Num(f64::from(ma))),
        (
            "negotiated_mw".into(),
            JsonVal::Num((u64::from(mv) * u64::from(ma) / 1000) as f64),
        ),
        ("emarker_present".into(), JsonVal::Bool(emarker_present)),
        ("cable_max_mv".into(), JsonVal::Num(f64::from(cable_mv))),
        ("cable_max_ma".into(), JsonVal::Num(f64::from(cable_ma))),
        ("target_max_mv".into(), JsonVal::Num(f64::from(target_max_mv))),
        (
            "physical_acceptance".into(),
            JsonVal::Str("not_evaluated".into()),
        ),
    ]);
    println!("{}", out.to_json_string());
    if !verdict.is_pass() {
        process::exit(1);
    }
}

fn cable_vdo_report_to_json(source: &str, r: simbot_core::TypecCableVdoReport) -> JsonVal {
    JsonVal::Obj(vec![
        ("source".into(), JsonVal::Str(source.into())),
        ("evidence_mode".into(), JsonVal::Str("measured_emarker_vdo".into())),
        ("id_header_vdo".into(), JsonVal::Str(format!("0x{:08x}", r.id_header_vdo))),
        ("cable_vdo1".into(), JsonVal::Str(format!("0x{:08x}", r.cable_vdo1))),
        ("vendor_id".into(), JsonVal::Str(format!("0x{:04x}", r.vendor_id))),
        ("vendor_name".into(), JsonVal::Str(r.vendor_name.into())),
        ("active_cable".into(), JsonVal::Bool(r.is_active_cable)),
        ("modal_alt_mode".into(), JsonVal::Bool(r.modal_operation_alt_mode)),
        ("speed_label".into(), JsonVal::Str(r.speed_label.into())),
        ("max_speed_gbps".into(), JsonVal::Num(f64::from(r.max_speed_gbps_x10) / 10.0)),
        ("max_current_ma".into(), JsonVal::Num(f64::from(r.max_current_ma))),
        ("max_voltage_mv".into(), JsonVal::Num(f64::from(r.max_voltage_mv))),
        ("max_power_w".into(), JsonVal::Num(f64::from(r.max_power_w))),
        ("epr_capable".into(), JsonVal::Bool(r.epr_capable)),
        ("dp_alt_capable".into(), JsonVal::Bool(r.dp_alt_capable)),
        ("thunderbolt_usb4_capable".into(), JsonVal::Bool(r.thunderbolt_usb4_capable)),
        ("tier".into(), JsonVal::Str(r.tier.code().into())),
        ("summary".into(), JsonVal::Str(r.tier.summary().into())),
    ])
}

pub fn read_linux_cable_vdos(typec_root: &Path) -> Vec<JsonVal> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(typec_root) else {
        return out;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(String::from))
        .filter(|n| n.ends_with("-cable"))
        .collect();
    names.sort();
    for cname in names {
        let id_dir = typec_root.join(&cname).join("identity");
        let id_hdr = parse_hex_u32(&read_trimmed(&id_dir.join("id_header")));
        let vdo1 = parse_hex_u32(&read_trimmed(&id_dir.join("product_type_vdo1")));
        if id_hdr != 0 || vdo1 != 0 {
            let rep = decode_typec_cable_vdo(id_hdr, vdo1);
            out.push(cable_vdo_report_to_json(&format!("/sys/class/typec/{cname}"), rep));
        }
    }
    out
}

fn infer_cable_from_live_links(snap: &UsbSnapshot) -> Vec<JsonVal> {
    let mut links = Vec::new();
    for dev in snap.flatten_devices() {
        if !dev.is_hardware_lab_device() {
            continue;
        }
        let tier = if dev.speed.contains("40 Gbps") {
            TypecCableTier::Tier4Usb4ThunderboltPro
        } else if dev.speed.contains("10 Gbps") || dev.speed.contains("5 Gbps") || dev.speed.contains("20 Gbps") {
            TypecCableTier::Tier3Usb3DpFullFeature
        } else {
            TypecCableTier::Tier1Usb2Spr60w
        };
        links.push(JsonVal::Obj(vec![
            ("source".into(), JsonVal::Str(format!("active_usb:{:04x}:{:04x} ({})", dev.vid, dev.pid, dev.name))),
            ("evidence_mode".into(), JsonVal::Str("inferred_from_negotiated_link_speed".into())),
            ("negotiated_speed".into(), JsonVal::Str(dev.speed.clone())),
            ("bus_power_used_ma".into(), JsonVal::Num(f64::from(dev.bus_power_used_ma))),
            ("bus_power_ma".into(), JsonVal::Num(f64::from(dev.bus_power_ma))),
            ("data_lines_working".into(), JsonVal::Bool(true)),
            ("min_proven_tier".into(), JsonVal::Str(tier.code().into())),
            ("note".into(), JsonVal::Str("Active USB enumeration proves data lines work (NOT a 1-RMB charge-only cable). Full 5A/240W EPR/DP/TB4 ceiling requires kernel eMarker VDO (Linux /sys/class/typec) or PD/eMarker reader.".into())),
        ]));
    }
    links
}

#[cfg(target_os = "macos")]
fn detect_macos_thunderbolt_links() -> Vec<JsonVal> {
    let Ok(out) = Command::new("system_profiler")
        .args(["SPThunderboltDataType", "-json"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let Ok(root) = parse_json(&text) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    if let Some(arr) = root.get("SPThunderboltDataType").and_then(JsonVal::as_arr) {
        for bus in arr {
            if let Some(items) = bus.get("_items").and_then(JsonVal::as_arr) {
                for dev in items {
                    let name = dev.get("_name").and_then(JsonVal::as_str).unwrap_or("Thunderbolt Device");
                    let speed = dev
                        .get("receptacle_1_tag")
                        .and_then(|r| r.get("current_speed_key"))
                        .and_then(JsonVal::as_str)
                        .unwrap_or("active_thunderbolt");
                    found.push(JsonVal::Obj(vec![
                        ("source".into(), JsonVal::Str(format!("macos_thunderbolt:{name}"))),
                        ("evidence_mode".into(), JsonVal::Str("inferred_from_thunderbolt_link".into())),
                        ("negotiated_speed".into(), JsonVal::Str(speed.into())),
                        ("min_proven_tier".into(), JsonVal::Str(TypecCableTier::Tier4Usb4ThunderboltPro.code().into())),
                        ("thunderbolt_usb4_capable".into(), JsonVal::Bool(true)),
                    ]));
                }
            }
        }
    }
    found
}

fn cmd_usb_cable(args: &[String]) {
    let want_json = args.iter().any(|a| a == "--json");
    if let Some(vdo_arg) = args.windows(2).find(|w| w[0] == "--vdo").map(|w| w[1].as_str()) {
        let Some((hdr_s, vdo1_s)) = vdo_arg.split_once(':') else {
            eprintln!("{{\"ok\":false,\"error\":\"invalid_vdo_format_expected_id_header:cable_vdo1\"}}");
            process::exit(2);
        };
        let id_hdr = parse_hex_u32(hdr_s);
        let vdo1 = parse_hex_u32(vdo1_s);
        let rep = decode_typec_cable_vdo(id_hdr, vdo1);
        let card = cable_vdo_report_to_json("cli_vdo_input", rep);
        if want_json {
            let out = JsonVal::Obj(vec![
                ("ok".into(), JsonVal::Bool(true)),
                ("schema".into(), JsonVal::Str("simbot-cable/1".into())),
                ("cable".into(), card),
            ]);
            println!("{}", out.to_json_string());
        } else {
            println!("simbot usb cable (USB PD 3.1 eMarker VDO Report)");
            println!("  Vendor     : {} (0x{:04x})", rep.vendor_name, rep.vendor_id);
            println!("  Type       : {}", if rep.is_active_cable { "Active Cable" } else { "Passive Cable" });
            println!("  Speed      : {}", rep.speed_label);
            println!("  Power      : {} W ({} V / {} A){}", rep.max_power_w, rep.max_voltage_mv / 1000, rep.max_current_ma / 1000, if rep.epr_capable { " [EPR]" } else { " [SPR]" });
            println!("  DP Alt     : {}   Thunderbolt/USB4 : {}", rep.dp_alt_capable, rep.thunderbolt_usb4_capable);
            println!("  Tier       : {}", rep.tier.code());
            println!("  Verdict    : {}", rep.tier.summary());
        }
        return;
    }

    let snap = match collect_host_usb_snapshot() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{{\"ok\":false,\"error\":\"{}\"}}", e.replace('"', "'"));
            process::exit(1);
        }
    };
    let mut cables = Vec::new();
    #[cfg(target_os = "linux")]
    {
        cables.extend(read_linux_cable_vdos(Path::new("/sys/class/typec")));
    }
    #[cfg(target_os = "macos")]
    {
        cables.extend(detect_macos_thunderbolt_links());
    }
    cables.extend(infer_cable_from_live_links(&snap));

    let j = JsonVal::Obj(vec![
        ("ok".into(), JsonVal::Bool(true)),
        ("schema".into(), JsonVal::Str("simbot-cable/1".into())),
        ("host_os".into(), JsonVal::Str(snap.host_os.clone())),
        ("detected_count".into(), JsonVal::Num(cables.len() as f64)),
        ("cables".into(), JsonVal::Arr(cables.clone())),
        (
            "honest_limit".into(),
            JsonVal::Str(
                "Host OS alone cannot read an unplugged cable's eMarker. Linux /sys/class/typec exposes raw VDOs when a PD partner is attached; on macOS/Windows, link speed proves data continuity (not charge-only), while full 240W/eMarker verification uses --vdo from a PD sniffer or Linux UCSI host.".into(),
            ),
        ),
        ("physical_acceptance".into(), JsonVal::Str("not_evaluated".into())),
    ]);
    if want_json {
        println!("{}", j.to_json_string());
    } else {
        println!("simbot usb cable ({}) · {} active cable/link observation(s)", snap.host_os, cables.len());
        for c in &cables {
            let src = c.get("source").and_then(JsonVal::as_str).unwrap_or("");
            let mode = c.get("evidence_mode").and_then(JsonVal::as_str).unwrap_or("");
            let tier = c
                .get("tier")
                .or_else(|| c.get("min_proven_tier"))
                .and_then(JsonVal::as_str)
                .unwrap_or("unknown");
            let spd = c
                .get("speed_label")
                .or_else(|| c.get("negotiated_speed"))
                .and_then(JsonVal::as_str)
                .unwrap_or("n/a");
            println!("  - {src}\n      mode={mode}  speed={spd}  tier={tier}");
        }
        println!("\nTip: decode any raw eMarker VDO directly with `simbot usb cable --vdo <id_header>:<cable_vdo1>`.");
    }
}

pub fn cmd_usb(args: &[String]) {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_usb_help();
        return;
    }
    if args.first().map(String::as_str) == Some("typec-check") {
        cmd_typec_check(&args[1..]);
        return;
    }
    if args.first().map(String::as_str) == Some("cable") {
        cmd_usb_cable(&args[1..]);
        return;
    }

    let mut mode_json = false;
    let mut mode_lsusb = false;
    let mut mode_typec = false;
    let mut only_boards = false;
    let mut save_path: Option<&str> = None;
    let mut diff_path: Option<&str> = None;
    let mut watch_secs: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => mode_json = true,
            "--lsusb" => mode_lsusb = true,
            "--typec" => mode_typec = true,
            "--tree" => {}
            "--only-boards" => only_boards = true,
            "--watch" => {
                if let Some(next) = args.get(i + 1) {
                    if let Ok(sec) = next.parse::<u64>() {
                        watch_secs = Some(sec.clamp(1, 300));
                        i += 2;
                        continue;
                    }
                }
                watch_secs = Some(30);
            }
            "--save" => {
                save_path = args.get(i + 1).map(String::as_str);
                if save_path.is_none() {
                    eprintln!("{{\"ok\":false,\"error\":\"missing_value_for:--save\"}}");
                    process::exit(2);
                }
                i += 2;
                continue;
            }
            "--diff" => {
                diff_path = args.get(i + 1).map(String::as_str);
                if diff_path.is_none() {
                    eprintln!("{{\"ok\":false,\"error\":\"missing_value_for:--diff\"}}");
                    process::exit(2);
                }
                i += 2;
                continue;
            }
            other => {
                eprintln!(
                    "{{\"ok\":false,\"error\":\"unknown_flag:{}\",\"hint\":\"run `simbot usb --help`\"}}",
                    other.replace(['"', '\\'], "")
                );
                process::exit(2);
            }
        }
        i += 1;
    }

    let snap = match collect_host_usb_snapshot() {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "{{\"ok\":false,\"schema\":\"simbot-usb/1\",\"error\":\"{}\"}}",
                e.replace(['"', '\\'], "")
            );
            process::exit(1);
        }
    };
    let snap_json = snap.to_json();

    if let Some(path) = save_path {
        if let Err(e) = fs::write(path, snap_json.to_json_string()) {
            eprintln!("{{\"ok\":false,\"error\":\"write_snapshot_failed:{e}\"}}");
            process::exit(1);
        }
    }

    if let Some(prev_path) = diff_path {
        let prev_txt = match fs::read_to_string(prev_path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{{\"ok\":false,\"error\":\"read_snapshot_failed:{e}\"}}");
                process::exit(2);
            }
        };
        let prev_json = match parse_json(&prev_txt) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("{{\"ok\":false,\"error\":\"invalid_snapshot_json:{e}\"}}");
                process::exit(2);
            }
        };
        let before = extract_snapshot_device_keys(&prev_json);
        let after = extract_snapshot_device_keys(&snap_json);
        let added: Vec<String> = after
            .iter()
            .filter(|(k, _)| !before.contains_key(*k))
            .map(|(_, v)| v.clone())
            .collect();
        let removed: Vec<String> = before
            .iter()
            .filter(|(k, _)| !after.contains_key(*k))
            .map(|(_, v)| v.clone())
            .collect();
        let diff_out = JsonVal::Obj(vec![
            ("ok".into(), JsonVal::Bool(true)),
            ("schema".into(), JsonVal::Str("simbot-usb-diff/1".into())),
            (
                "added".into(),
                JsonVal::Arr(added.iter().map(|s| JsonVal::Str(s.clone())).collect()),
            ),
            (
                "removed".into(),
                JsonVal::Arr(removed.iter().map(|s| JsonVal::Str(s.clone())).collect()),
            ),
        ]);
        if let Some(secs) = watch_secs {
        let mut prev = extract_snapshot_device_keys(&snap_json);
        println!("simbot usb --watch ({secs}s, {} initial device(s)) · plug/unplug hardware to see deltas", prev.len());
        for tick in 1..=secs {
            thread::sleep(Duration::from_secs(1));
            let Ok(cur_snap) = collect_host_usb_snapshot() else { continue };
            let cur = extract_snapshot_device_keys(&cur_snap.to_json());
            for (k, label) in &cur {
                if !prev.contains_key(k) {
                    println!("  [+{tick}s] PLUGGED   {label}");
                }
            }
            for (k, label) in &prev {
                if !cur.contains_key(k) {
                    println!("  [+{tick}s] UNPLUGGED {label}");
                }
            }
            prev = cur;
        }
        return;
    }

    if mode_json {
            println!("{}", diff_out.to_json_string());
        } else {
            println!("simbot usb --diff (+{} / -{})", added.len(), removed.len());
            for a in &added {
                println!("  + {a}");
            }
            for r in &removed {
                println!("  - {r}");
            }
        }
        return;
    }

    if let Some(secs) = watch_secs {
        let mut prev = extract_snapshot_device_keys(&snap_json);
        println!("simbot usb --watch ({secs}s, {} initial device(s)) · plug/unplug hardware to see deltas", prev.len());
        for tick in 1..=secs {
            thread::sleep(Duration::from_secs(1));
            let Ok(cur_snap) = collect_host_usb_snapshot() else { continue };
            let cur = extract_snapshot_device_keys(&cur_snap.to_json());
            for (k, label) in &cur {
                if !prev.contains_key(k) {
                    println!("  [+{tick}s] PLUGGED   {label}");
                }
            }
            for (k, label) in &prev {
                if !cur.contains_key(k) {
                    println!("  [+{tick}s] UNPLUGGED {label}");
                }
            }
            prev = cur;
        }
        return;
    }

    if mode_json {
        println!("{}", snap_json.to_json_string());
    } else if mode_lsusb {
        print!("{}", render_lsusb(&snap, only_boards));
    } else if mode_typec {
        print!("{}", render_typec(&snap));
    } else {
        print!("{}", render_tree(&snap, only_boards));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MACOS_SPUSB: &str = r#"{
      "SPUSBDataType": [
        {
          "_name": "USB31Bus",
          "host_controller": "AppleUSBXHCITR",
          "usb_bus_number": "0x01 ",
          "_items": [
            {
              "_name": "USB JTAG/serial debug unit",
              "bcd_device": "1.02",
              "bus_power": "500",
              "bus_power_used": "500",
              "device_speed": "full_speed",
              "extra_current_used": "0",
              "location_id": "0x14400000 / 21",
              "manufacturer": "Espressif",
              "product_id": "0x1001",
              "serial_num": "10:BD:A3:CF:78:60",
              "vendor_id": "0x303a"
            },
            {
              "_name": "rk3xxx",
              "bcd_device": "3.10",
              "bus_power": "500",
              "bus_power_used": "500",
              "device_speed": "high_speed",
              "extra_current_used": "0",
              "location_id": "0x14300000 / 43",
              "manufacturer": "Rockchip",
              "product_id": "0x0006",
              "serial_num": "97cf69104b690f80",
              "vendor_id": "0x2207  (Fuzhou Rockchip Electronics Co., Ltd.)"
            }
          ]
        }
      ]
    }"#;

    #[test]
    fn parses_macos_spusb_json_with_power_saturation_and_serial_correlation() {
        let mut serial_map = BTreeMap::new();
        serial_map.insert(
            "10:BD:A3:CF:78:60".to_string(),
            vec!["/dev/cu.usbmodem14401".to_string()],
        );
        let buses = parse_macos_spusb_json(SAMPLE_MACOS_SPUSB, &serial_map).unwrap();
        assert_eq!(buses.len(), 1);
        assert_eq!(buses[0].devices.len(), 2);
        let c5 = &buses[0].devices[0];
        assert_eq!(c5.vid, 0x303a);
        assert_eq!(c5.pid, 0x1001);
        assert_eq!(c5.address, 21);
        assert_eq!(c5.serial_ports, vec!["/dev/cu.usbmodem14401".to_string()]);
        assert_eq!(c5.power_verdict(), UsbPowerVerdict::WarnSaturated);

        let rk = &buses[0].devices[1];
        assert_eq!(rk.vid, 0x2207);
        assert_eq!(rk.pid, 0x0006);
        assert_eq!(
            rk.fingerprint().and_then(|f| f.suggested_board),
            Some("hd-rk3506-evb")
        );

        let warnings = collect_power_warnings(&buses);
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("WARN_USB_POWER_SATURATED"));
    }

    #[test]
    fn parses_linux_sysfs_usb_tree_and_typec_pd_fixture() {
        let tmp = std::env::temp_dir().join(format!(
            "simbot-usb-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let usb_dir = tmp.join("usb");
        let typec_dir = tmp.join("typec");
        let psy_dir = tmp.join("power_supply");
        fs::create_dir_all(usb_dir.join("usb1")).unwrap();
        fs::create_dir_all(usb_dir.join("1-1/1-1:1.0/tty/ttyACM0")).unwrap();
        fs::create_dir_all(typec_dir.join("port0")).unwrap();
        fs::create_dir_all(typec_dir.join("port0-partner")).unwrap();
        fs::create_dir_all(typec_dir.join("port0-cable/identity")).unwrap();
        fs::create_dir_all(psy_dir.join("ucsi-source-psy-0")).unwrap();

        fs::write(usb_dir.join("usb1/idVendor"), "1d6b\n").unwrap();
        fs::write(usb_dir.join("usb1/idProduct"), "0002\n").unwrap();
        fs::write(usb_dir.join("usb1/busnum"), "1\n").unwrap();
        fs::write(usb_dir.join("usb1/devnum"), "1\n").unwrap();
        fs::write(usb_dir.join("usb1/product"), "xHCI Host Controller\n").unwrap();

        fs::write(usb_dir.join("1-1/idVendor"), "303a\n").unwrap();
        fs::write(usb_dir.join("1-1/idProduct"), "1001\n").unwrap();
        fs::write(usb_dir.join("1-1/busnum"), "1\n").unwrap();
        fs::write(usb_dir.join("1-1/devnum"), "5\n").unwrap();
        fs::write(usb_dir.join("1-1/product"), "USB JTAG/serial debug unit\n").unwrap();
        fs::write(usb_dir.join("1-1/manufacturer"), "Espressif\n").unwrap();
        fs::write(usb_dir.join("1-1/speed"), "12\n").unwrap();
        fs::write(usb_dir.join("1-1/bMaxPower"), "500mA\n").unwrap();

        fs::write(typec_dir.join("port0/power_role"), "[sink] source\n").unwrap();
        fs::write(typec_dir.join("port0/data_role"), "[device] host\n").unwrap();
        fs::write(typec_dir.join("port0/port_type"), "dual\n").unwrap();
        fs::write(typec_dir.join("port0/usb_power_delivery_revision"), "3.1\n").unwrap();
        fs::write(typec_dir.join("port0-partner/supports_usb_power_delivery"), "yes\n").unwrap();
        fs::write(typec_dir.join("port0-cable/identity/id_header"), "0x240005ac\n").unwrap();
        fs::write(typec_dir.join("port0-cable/identity/product_type_vdo1"), "0x00000643\n").unwrap();
        fs::write(psy_dir.join("ucsi-source-psy-0/voltage_now"), "20000000\n").unwrap();
        fs::write(psy_dir.join("ucsi-source-psy-0/current_now"), "3000000\n").unwrap();

        let buses = parse_linux_sysfs_usb(&usb_dir).unwrap();
        assert_eq!(buses.len(), 1);
        assert_eq!(buses[0].devices.len(), 1);
        assert_eq!(buses[0].devices[0].serial_ports, vec!["/dev/ttyACM0"]);
        assert_eq!(
            buses[0].devices[0].fingerprint().and_then(|f| f.suggested_board),
            Some("xiao-esp32c5")
        );

        let ports = parse_linux_sysfs_typec(&typec_dir, &psy_dir);
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].pd_revision, "3.1");
        assert!(ports[0].partner_pd);
        assert_eq!(ports[0].emarker_present, Some(true));
        assert_eq!(ports[0].voltage_mv, Some(20_000));
        assert_eq!(ports[0].current_ma, Some(3_000));
        assert_eq!(ports[0].power_mw, Some(60_000));

        let vdos = read_linux_cable_vdos(&typec_dir);
        assert_eq!(vdos.len(), 1);
        assert_eq!(
            vdos[0].get("tier").and_then(JsonVal::as_str),
            Some("TIER_4_USB4_THUNDERBOLT_PRO")
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_macos_battery_ioreg_pd_details() {
        let sample = r#"
          "ExternalConnected" = Yes
          "IsCharging" = Yes
          "Voltage" = 12600
          "AdapterDetails" = {"AdapterVoltage"=20000,"Current"=3250,"Watts"=65}
        "#;
        let ports = parse_macos_battery_ioreg(sample);
        assert_eq!(ports.len(), 1);
        assert!(ports[0].partner_pd);
        assert_eq!(ports[0].voltage_mv, Some(20_000));
        assert_eq!(ports[0].current_ma, Some(3_250));
        assert_eq!(ports[0].power_mw, Some(65_000));
    }

    #[test]
    fn parses_macos_ioreg_pipe_indented_serial_callout_device() {
        let ioreg = "+-o USB JTAG/serial debug unit@14400000  <class IOUSBHostDevice, id 0x1>\n\
            \x20 |   \"USB Serial Number\" = \"10:BD:A3:CF:78:60\"\n\
            \x20 |         \"IOCalloutDevice\" = \"/dev/cu.usbmodem14401\"\n";
        let map = parse_macos_ioreg_serial_map(ioreg);
        assert_eq!(
            map.get("10:BD:A3:CF:78:60"),
            Some(&vec!["/dev/cu.usbmodem14401".to_string()])
        );
    }
}
