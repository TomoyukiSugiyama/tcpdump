use chrono::{DateTime, Local};
use std::{
    fmt::{self, Write as FmtWrite},
    net::Ipv4Addr,
    time::SystemTime,
};

#[derive(Clone)]
pub(crate) struct CapturedPacket {
    pub(crate) summary: SummaryRow,
    pub(crate) details: Vec<DetailEntry>,
    pub(crate) raw: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct SummaryRow {
    pub(crate) source: String,
    pub(crate) destination: String,
    pub(crate) protocol: String,
    pub(crate) length: usize,
    pub(crate) info: String,
    pub(crate) cached_time: String,
}

#[derive(Clone)]
pub(crate) struct DetailEntry {
    pub(crate) label: &'static str,
    pub(crate) value: String,
}

impl DetailEntry {
    pub(crate) fn new(label: &'static str, value: String) -> Self {
        Self { label, value }
    }
}

pub(crate) fn describe_packet(bytes: &[u8]) -> Result<CapturedPacket, &'static str> {
    const ETH_HEADER_LEN: usize = 14;

    if bytes.len() < ETH_HEADER_LEN {
        return Err("frame too short for Ethernet header");
    }

    let mut dst_mac = [0u8; 6];
    dst_mac.copy_from_slice(&bytes[..6]);
    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&bytes[6..12]);
    let ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
    let frame_len = bytes.len();

    let timestamp = SystemTime::now();
    let cached_time = format_cached_time(timestamp);
    let mut details = vec![
        DetailEntry::new("Timestamp", cached_time.clone()),
        DetailEntry::new("Frame", format!("{frame_len} bytes")),
        DetailEntry::new(
            "Ethernet",
            format!(
                "{} -> {} type=0x{:04x}",
                MacAddr(src_mac),
                MacAddr(dst_mac),
                ethertype
            ),
        ),
    ];

    let mut summary = SummaryRow {
        source: MacAddr(src_mac).to_string(),
        destination: MacAddr(dst_mac).to_string(),
        protocol: format!("0x{:04x}", ethertype),
        length: frame_len,
        info: format!("ethertype=0x{:04x}", ethertype),
        cached_time,
    };

    if ethertype != 0x0800 {
        return Ok(CapturedPacket {
            summary,
            details,
            raw: bytes.to_vec(),
        });
    }

    let ip_bytes = &bytes[ETH_HEADER_LEN..];
    if ip_bytes.len() < 20 {
        return Err("frame too short for IPv4 header");
    }

    let version = ip_bytes[0] >> 4;
    if version != 4 {
        return Err("unexpected IPv4 version");
    }

    let ihl = (ip_bytes[0] & 0x0f) as usize * 4;
    if ihl < 20 {
        return Err("invalid IPv4 header length");
    }
    if ip_bytes.len() < ihl {
        return Err("truncated IPv4 header");
    }

    let total_length = u16::from_be_bytes([ip_bytes[2], ip_bytes[3]]) as usize;
    let ttl = ip_bytes[8];
    let protocol = ip_bytes[9];
    let src_ip = Ipv4Addr::new(ip_bytes[12], ip_bytes[13], ip_bytes[14], ip_bytes[15]);
    let dst_ip = Ipv4Addr::new(ip_bytes[16], ip_bytes[17], ip_bytes[18], ip_bytes[19]);

    summary.source = src_ip.to_string();
    summary.destination = dst_ip.to_string();
    summary.protocol = if protocol == 6 {
        "TCP".to_string()
    } else {
        format!("IPv4/{protocol}")
    };

    details.push(DetailEntry::new(
        "IPv4",
        format!(
            "{} -> {} TTL={} TotalLen={}",
            src_ip, dst_ip, ttl, total_length
        ),
    ));

    if protocol != 6 {
        summary.info = format!("proto={} ttl={} total_len={}", protocol, ttl, total_length);
        return Ok(CapturedPacket {
            summary,
            details,
            raw: bytes.to_vec(),
        });
    }

    let tcp_bytes = &ip_bytes[ihl..];
    if tcp_bytes.len() < 20 {
        return Err("frame too short for TCP header");
    }

    let src_port = u16::from_be_bytes([tcp_bytes[0], tcp_bytes[1]]);
    let dst_port = u16::from_be_bytes([tcp_bytes[2], tcp_bytes[3]]);
    let seq = u32::from_be_bytes([tcp_bytes[4], tcp_bytes[5], tcp_bytes[6], tcp_bytes[7]]);
    let ack = u32::from_be_bytes([tcp_bytes[8], tcp_bytes[9], tcp_bytes[10], tcp_bytes[11]]);
    let offset_reserved_flags = u16::from_be_bytes([tcp_bytes[12], tcp_bytes[13]]);
    let data_offset = ((offset_reserved_flags >> 12) & 0x0f) as usize * 4;
    if data_offset < 20 {
        return Err("invalid TCP header length");
    }
    if tcp_bytes.len() < data_offset {
        return Err("truncated TCP header");
    }

    let flags = offset_reserved_flags & 0x01ff;
    let window = u16::from_be_bytes([tcp_bytes[14], tcp_bytes[15]]);
    let expected_segment_len = total_length.saturating_sub(ihl);
    let captured_segment_len = tcp_bytes.len();
    let effective_segment_len = captured_segment_len.min(expected_segment_len);
    let payload_len = effective_segment_len.saturating_sub(data_offset);

    summary.info = format!(
        "{} -> {} seq={} ack={} flags=[{}] len={}",
        src_port,
        dst_port,
        seq,
        ack,
        TcpFlags(flags),
        payload_len
    );

    details.push(DetailEntry::new(
        "TCP",
        format!(
            "{} -> {} Seq={} Ack={} Window={} Header={} Payload={}",
            src_port, dst_port, seq, ack, window, data_offset, payload_len
        ),
    ));
    details.push(DetailEntry::new("Flags", TcpFlags(flags).to_string()));

    Ok(CapturedPacket {
        summary,
        details,
        raw: bytes.to_vec(),
    })
}

pub(crate) fn format_hexdump(data: &[u8]) -> String {
    if data.is_empty() {
        return String::from("<empty>");
    }
    let mut output = String::new();
    for (index, chunk) in data.chunks(16).enumerate() {
        let offset = index * 16;
        let _ = write!(output, "{offset:04x}  ");
        for i in 0..16 {
            if let Some(byte) = chunk.get(i) {
                let _ = write!(output, "{:02x} ", byte);
            } else {
                output.push_str("   ");
            }
            if i == 7 {
                output.push(' ');
            }
        }
        output.push(' ');
        for byte in chunk {
            let ch = if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            };
            output.push(ch);
        }
        output.push('\n');
    }
    output
}

fn format_cached_time(ts: SystemTime) -> String {
    let datetime: DateTime<Local> = ts.into();
    datetime.format("%H:%M:%S%.3f").to_string()
}

#[derive(Clone, Copy)]
struct MacAddr([u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

struct TcpFlags(u16);

impl fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: &[(u16, &str)] = &[
            (0x100, "NS"),
            (0x080, "CWR"),
            (0x040, "ECE"),
            (0x020, "URG"),
            (0x010, "ACK"),
            (0x008, "PSH"),
            (0x004, "RST"),
            (0x002, "SYN"),
            (0x001, "FIN"),
        ];

        let mut wrote = false;
        for (mask, name) in NAMES {
            if self.0 & mask != 0 {
                if wrote {
                    f.write_str(",")?;
                }
                f.write_str(name)?;
                wrote = true;
            }
        }

        if !wrote {
            f.write_str("none")?;
        }

        Ok(())
    }
}
