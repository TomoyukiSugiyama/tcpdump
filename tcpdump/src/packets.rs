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
    let frame_len = bytes.len();
    let timestamp = SystemTime::now();
    let cached_time = format_cached_time(timestamp);

    let (ethernet, payload) = parse_ethernet(bytes)?;

    let mut details = vec![
        DetailEntry::new("Timestamp", cached_time.clone()),
        DetailEntry::new("Frame", format!("{frame_len} bytes")),
        DetailEntry::new(
            "Ethernet",
            format!(
                "{} -> {} type=0x{:04x}",
                MacAddr(ethernet.src_mac),
                MacAddr(ethernet.dst_mac),
                ethernet.ethertype
            ),
        ),
    ];

    let mut summary = SummaryRow {
        source: MacAddr(ethernet.src_mac).to_string(),
        destination: MacAddr(ethernet.dst_mac).to_string(),
        protocol: format!("0x{:04x}", ethernet.ethertype),
        length: frame_len,
        info: format!("ethertype=0x{:04x}", ethernet.ethertype),
        cached_time,
    };

    if ethernet.ethertype != 0x0800 {
        return Ok(CapturedPacket {
            summary,
            details,
            raw: bytes.to_vec(),
        });
    }

    let (ipv4, transport) = parse_ipv4(payload)?;

    summary.source = ipv4.src.to_string();
    summary.destination = ipv4.dst.to_string();
    summary.protocol = if ipv4.protocol == 6 {
        "TCP".to_string()
    } else {
        format!("IPv4/{}", ipv4.protocol)
    };

    details.push(DetailEntry::new(
        "IPv4",
        format!(
            "{} -> {} TTL={} TotalLen={}",
            ipv4.src, ipv4.dst, ipv4.ttl, ipv4.total_length
        ),
    ));

    if ipv4.protocol != 6 {
        summary.info = format!(
            "proto={} ttl={} total_len={}",
            ipv4.protocol, ipv4.ttl, ipv4.total_length
        );
        return Ok(CapturedPacket {
            summary,
            details,
            raw: bytes.to_vec(),
        });
    }

    let tcp = parse_tcp(transport, &ipv4)?;

    summary.info = format!(
        "{} -> {} seq={} ack={} flags=[{}] len={}",
        tcp.src_port,
        tcp.dst_port,
        tcp.seq,
        tcp.ack,
        TcpFlags(tcp.flags),
        tcp.payload_len
    );

    details.push(DetailEntry::new(
        "TCP",
        format!(
            "{} -> {} Seq={} Ack={} Window={} Header={} Payload={}",
            tcp.src_port,
            tcp.dst_port,
            tcp.seq,
            tcp.ack,
            tcp.window,
            tcp.data_offset,
            tcp.payload_len
        ),
    ));
    details.push(DetailEntry::new("Flags", TcpFlags(tcp.flags).to_string()));

    Ok(CapturedPacket {
        summary,
        details,
        raw: bytes.to_vec(),
    })
}

fn parse_ethernet(bytes: &[u8]) -> Result<(EthernetHeader, &[u8]), &'static str> {
    const ETH_HEADER_LEN: usize = 14;

    if bytes.len() < ETH_HEADER_LEN {
        return Err("frame too short for Ethernet header");
    }

    let mut dst_mac = [0u8; 6];
    dst_mac.copy_from_slice(&bytes[..6]);
    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&bytes[6..12]);
    let ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);

    Ok((
        EthernetHeader {
            src_mac,
            dst_mac,
            ethertype,
        },
        &bytes[ETH_HEADER_LEN..],
    ))
}

fn parse_ipv4(bytes: &[u8]) -> Result<(Ipv4Header, &[u8]), &'static str> {
    if bytes.len() < 20 {
        return Err("frame too short for IPv4 header");
    }

    let version = bytes[0] >> 4;
    if version != 4 {
        return Err("unexpected IPv4 version");
    }

    let header_len = (bytes[0] & 0x0f) as usize * 4;
    if header_len < 20 {
        return Err("invalid IPv4 header length");
    }
    if bytes.len() < header_len {
        return Err("truncated IPv4 header");
    }

    let total_length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    let ttl = bytes[8];
    let protocol = bytes[9];
    let src = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);

    Ok((
        Ipv4Header {
            src,
            dst,
            ttl,
            protocol,
            header_len,
            total_length,
        },
        &bytes[header_len..],
    ))
}

pub(crate) fn tcp_ports(bytes: &[u8]) -> Option<(u16, u16)> {
    let (ethernet, payload) = parse_ethernet(bytes).ok()?;
    if ethernet.ethertype != 0x0800 {
        return None;
    }

    let (ipv4, transport) = parse_ipv4(payload).ok()?;
    if ipv4.protocol != 6 {
        return None;
    }

    if transport.len() < 4 {
        return None;
    }

    let src_port = u16::from_be_bytes([transport[0], transport[1]]);
    let dst_port = u16::from_be_bytes([transport[2], transport[3]]);
    Some((src_port, dst_port))
}

fn parse_tcp(bytes: &[u8], ipv4: &Ipv4Header) -> Result<TcpHeader, &'static str> {
    if bytes.len() < 20 {
        return Err("frame too short for TCP header");
    }

    let src_port = u16::from_be_bytes([bytes[0], bytes[1]]);
    let dst_port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let seq = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let ack = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let offset_reserved_flags = u16::from_be_bytes([bytes[12], bytes[13]]);
    let data_offset = ((offset_reserved_flags >> 12) & 0x0f) as usize * 4;
    if data_offset < 20 {
        return Err("invalid TCP header length");
    }
    if bytes.len() < data_offset {
        return Err("truncated TCP header");
    }

    let flags = offset_reserved_flags & 0x01ff;
    let window = u16::from_be_bytes([bytes[14], bytes[15]]);
    let expected_segment_len = ipv4.total_length.saturating_sub(ipv4.header_len);
    let captured_segment_len = bytes.len();
    let effective_segment_len = captured_segment_len.min(expected_segment_len);
    let payload_len = effective_segment_len.saturating_sub(data_offset);

    Ok(TcpHeader {
        src_port,
        dst_port,
        seq,
        ack,
        data_offset,
        flags,
        window,
        payload_len,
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

struct EthernetHeader {
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    ethertype: u16,
}

struct Ipv4Header {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ttl: u8,
    protocol: u8,
    header_len: usize,
    total_length: usize,
}

struct TcpHeader {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    data_offset: usize,
    flags: u16,
    window: u16,
    payload_len: usize,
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
