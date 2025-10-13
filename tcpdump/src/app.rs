use crate::packets::{tcp_ports, CapturedPacket};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::VecDeque;

const MAX_PACKETS: usize = 512;

pub(crate) struct App {
    packets: VecDeque<CapturedPacket>,
    selected: Option<usize>,
    filter: PacketFilter,
}

impl App {
    pub(crate) fn new() -> Self {
        Self {
            packets: VecDeque::new(),
            selected: None,
            filter: PacketFilter::default(),
        }
    }

    pub(crate) fn on_packet(&mut self, packet: CapturedPacket) {
        if !self.filter.matches(&packet) {
            return;
        }

        let follow_tail = self
            .selected
            .map(|idx| idx + 1 == self.packets.len())
            .unwrap_or(true);

        self.packets.push_back(packet);

        if self.packets.len() > MAX_PACKETS {
            self.packets.pop_front();
            if let Some(idx) = self.selected {
                self.selected = Some(idx.saturating_sub(1));
            }
        }

        if self.packets.is_empty() {
            self.selected = None;
        } else if follow_tail || self.selected.is_none() {
            self.selected = Some(self.packets.len() - 1);
        } else if let Some(idx) = self.selected
            && idx >= self.packets.len()
        {
            self.selected = Some(self.packets.len() - 1);
        }
    }

    pub(crate) fn handle_input(&mut self, event: InputEvent) -> bool {
        match event {
            InputEvent::Key(KeyEvent {
                code, modifiers, ..
            }) => {
                if modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(code, KeyCode::Char('c') | KeyCode::Char('C'))
                {
                    return true;
                }

                match code {
                    KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => return true,
                    KeyCode::Up => self.select_prev(1),
                    KeyCode::Down => self.select_next(1),
                    KeyCode::PageUp => self.select_prev(10),
                    KeyCode::PageDown => self.select_next(10),
                    KeyCode::Home => self.select_first(),
                    KeyCode::End => self.select_last(),
                    _ => {}
                }
            }
            InputEvent::Resize => {}
        }
        false
    }

    pub(crate) fn packets(&self) -> &VecDeque<CapturedPacket> {
        &self.packets
    }

    pub(crate) fn selected(&self) -> Option<usize> {
        self.selected
    }

    pub(crate) fn current_packet(&self) -> Option<&CapturedPacket> {
        self.selected.and_then(|idx| self.packets.get(idx))
    }

    pub(crate) fn filter_mut(&mut self) -> &mut PacketFilter {
        &mut self.filter
    }

    pub(crate) fn summary_start(&self, capacity: usize) -> usize {
        if self.packets.len() <= capacity {
            return 0;
        }
        let selected = self
            .selected
            .unwrap_or_else(|| self.packets.len().saturating_sub(1));
        if selected < capacity {
            0
        } else {
            selected + 1 - capacity
        }
    }

    fn select_prev(&mut self, count: usize) {
        if self.packets.is_empty() {
            return;
        }
        let current = self.selected.unwrap_or(0);
        let new = current.saturating_sub(count);
        self.selected = Some(new);
    }

    fn select_next(&mut self, count: usize) {
        if self.packets.is_empty() {
            return;
        }
        let current = self
            .selected
            .unwrap_or_else(|| self.packets.len().saturating_sub(1));
        let new = (current + count).min(self.packets.len().saturating_sub(1));
        self.selected = Some(new);
    }

    fn select_first(&mut self) {
        if self.packets.is_empty() {
            return;
        }
        self.selected = Some(0);
    }

    fn select_last(&mut self) {
        if self.packets.is_empty() {
            return;
        }
        self.selected = Some(self.packets.len() - 1);
    }
}

pub(crate) enum InputEvent {
    Key(KeyEvent),
    Resize,
}

#[derive(Debug, Clone)]
pub(crate) struct PacketFilter {
    port: Option<u16>,
}

impl Default for PacketFilter {
    fn default() -> Self {
        Self { port: None }
    }
}

impl PacketFilter {
    pub(crate) fn set_port(&mut self, port: Option<u16>) {
        self.port = port;
    }

    fn matches(&self, packet: &CapturedPacket) -> bool {
        if let Some(target) = self.port {
            if let Some((src, dst)) = SummaryPorts::from_summary(packet) {
                return src == target || dst == target;
            }

            if let Some((src, dst)) = tcp_ports(&packet.raw) {
                return src == target || dst == target;
            }
        }

        true
    }
}

struct SummaryPorts;

impl SummaryPorts {
    fn from_summary(packet: &CapturedPacket) -> Option<(u16, u16)> {
        let summary = &packet.summary.info;
        let mut parts = summary.split_whitespace();
        let src_port = parts.next()?.parse::<u16>().ok()?;
        let arrow = parts.next()?;
        if arrow != "->" {
            return None;
        }
        let dst_port = parts.next()?.parse::<u16>().ok()?;
        Some((src_port, dst_port))
    }
}
