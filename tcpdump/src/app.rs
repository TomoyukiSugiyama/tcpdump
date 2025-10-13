use crate::packets::{CapturedPacket, tcp_ports};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::VecDeque;

const MAX_PACKETS: usize = 512;

pub(crate) struct App {
    packets: VecDeque<CapturedPacket>,
    selected: Option<usize>,
    filter: PacketFilter,
    filter_input: Option<String>,
    buffered_packets: VecDeque<CapturedPacket>,
    view: ViewTab,
    raw_scroll: usize,
    raw_view_height: usize,
    detail_scroll: usize,
    detail_view_height: usize,
}

impl App {
    pub(crate) fn new() -> Self {
        Self {
            packets: VecDeque::new(),
            selected: None,
            filter: PacketFilter::default(),
            filter_input: None,
            buffered_packets: VecDeque::new(),
            view: ViewTab::Packets,
            raw_scroll: 0,
            raw_view_height: 1,
            detail_scroll: 0,
            detail_view_height: 1,
        }
    }

    pub(crate) fn on_packet(&mut self, packet: CapturedPacket) {
        if !self.filter.matches(&packet) {
            return;
        }

        if self.filter_input.is_some() {
            if self.buffered_packets.len() == MAX_PACKETS {
                self.buffered_packets.pop_front();
            }
            self.buffered_packets.push_back(packet);
            return;
        }

        self.push_packet(packet);
    }

    fn push_packet(&mut self, packet: CapturedPacket) {
        let follow_tail = self
            .selected
            .map(|idx| idx + 1 == self.packets.len())
            .unwrap_or(true);

        self.packets.push_back(packet);

        if self.packets.len() > MAX_PACKETS {
            self.packets.pop_front();
            if let Some(idx) = self.selected {
                self.set_selected(Some(idx.saturating_sub(1)));
            }
        }

        if self.packets.is_empty() {
            self.set_selected(None);
        } else if follow_tail || self.selected.is_none() {
            let new_idx = self.packets.len() - 1;
            self.set_selected(Some(new_idx));
        } else if let Some(idx) = self.selected
            && idx >= self.packets.len()
        {
            let new_idx = self.packets.len() - 1;
            self.set_selected(Some(new_idx));
        }
    }

    fn flush_pending(&mut self) {
        while let Some(packet) = self.buffered_packets.pop_front() {
            if !self.filter.matches(&packet) {
                continue;
            }
            self.push_packet(packet);
        }
    }

    pub(crate) fn handle_input(&mut self, event: InputEvent) -> bool {
        match event {
            InputEvent::Key(KeyEvent {
                code, modifiers, ..
            }) => {
                if let Some(input) = self.filter_input.as_mut() {
                    match code {
                        KeyCode::Esc => {
                            self.filter_input = None;
                            self.buffered_packets.clear();
                        }
                        KeyCode::Enter => {
                            self.apply_filter_input();
                            self.filter_input = None;
                            self.clear_packets();
                            self.flush_pending();
                        }
                        KeyCode::Backspace => {
                            input.pop();
                        }
                        KeyCode::Char(ch)
                            if !modifiers.contains(KeyModifiers::CONTROL)
                                && ch.is_ascii_digit()
                                && input.len() < 5 =>
                        {
                            input.push(ch);
                        }
                        _ => {}
                    }
                    return false;
                }

                if modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(code, KeyCode::Char('c') | KeyCode::Char('C'))
                {
                    return true;
                }

                match code {
                    KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => return true,
                    KeyCode::Char('f') | KeyCode::Char('F') => {
                        self.filter_input = Some(String::new());
                        self.buffered_packets.clear();
                    }
                    KeyCode::Tab | KeyCode::Right => self.select_next_view(),
                    KeyCode::BackTab | KeyCode::Left => self.select_prev_view(),
                    KeyCode::Char('1') => self.set_view(ViewTab::Packets),
                    KeyCode::Char('2') => self.set_view(ViewTab::Details),
                    KeyCode::Char('3') => self.set_view(ViewTab::RawBytes),
                    KeyCode::Up => self.handle_up(),
                    KeyCode::Down => self.handle_down(),
                    KeyCode::PageUp => self.handle_page_up(),
                    KeyCode::PageDown => self.handle_page_down(),
                    KeyCode::Home => self.handle_home(),
                    KeyCode::End => self.handle_end(),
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

    pub(crate) fn view(&self) -> ViewTab {
        self.view
    }

    pub(crate) fn detail_scroll(&self) -> usize {
        self.detail_scroll
    }

    pub(crate) fn raw_scroll(&self) -> usize {
        self.raw_scroll
    }

    pub(crate) fn detail_line_count(&self) -> usize {
        match self.current_packet() {
            Some(packet) => packet.details.len(),
            None => 0,
        }
    }

    pub(crate) fn raw_line_count(&self) -> usize {
        match self.current_packet() {
            Some(packet) => {
                if packet.raw.is_empty() {
                    1
                } else {
                    (packet.raw.len() + 15) / 16
                }
            }
            None => 0,
        }
    }

    pub(crate) fn set_detail_view_height(&mut self, height: usize) {
        let height = height.max(1);
        if self.detail_view_height != height {
            self.detail_view_height = height;
            self.ensure_detail_scroll_in_bounds();
        }
    }

    pub(crate) fn set_raw_view_height(&mut self, height: usize) {
        let height = height.max(1);
        if self.raw_view_height != height {
            self.raw_view_height = height;
            self.ensure_raw_scroll_in_bounds();
        }
    }

    pub(crate) fn filter_port(&self) -> Option<u16> {
        self.filter.port()
    }

    pub(crate) fn filter_input(&self) -> Option<&str> {
        self.filter_input.as_deref()
    }

    pub(crate) fn set_filter_port(&mut self, port: Option<u16>) {
        self.filter.set_port(port);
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
        self.set_selected(Some(new));
    }

    fn select_next(&mut self, count: usize) {
        if self.packets.is_empty() {
            return;
        }
        let current = self
            .selected
            .unwrap_or_else(|| self.packets.len().saturating_sub(1));
        let new = (current + count).min(self.packets.len().saturating_sub(1));
        self.set_selected(Some(new));
    }

    fn select_first(&mut self) {
        if self.packets.is_empty() {
            return;
        }
        self.set_selected(Some(0));
    }

    fn select_last(&mut self) {
        if self.packets.is_empty() {
            return;
        }
        let new_idx = self.packets.len() - 1;
        self.set_selected(Some(new_idx));
    }

    fn clear_packets(&mut self) {
        self.packets.clear();
        self.set_selected(None);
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

    pub(crate) fn port(&self) -> Option<u16> {
        self.port
    }

    fn matches(&self, packet: &CapturedPacket) -> bool {
        if let Some(target) = self.port {
            if let Some((src, dst)) = SummaryPorts::from_summary(packet) {
                return src == target || dst == target;
            }

            if let Some((src, dst)) = tcp_ports(&packet.raw) {
                return src == target || dst == target;
            }

            return false;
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

impl App {
    fn apply_filter_input(&mut self) {
        if let Some(input) = self.filter_input.as_ref() {
            match input.trim() {
                "" => self.filter.set_port(None),
                digits => {
                    if let Ok(port) = digits.parse::<u16>() {
                        self.filter.set_port(Some(port));
                    }
                }
            }
        }
    }

    fn set_selected(&mut self, selected: Option<usize>) {
        if self.selected != selected {
            self.selected = selected;
            self.raw_scroll = 0;
            self.detail_scroll = 0;
        }
    }

    fn select_next_view(&mut self) {
        self.view = self.view.next();
        self.ensure_raw_scroll_in_bounds();
    }

    fn select_prev_view(&mut self) {
        self.view = self.view.prev();
        self.ensure_raw_scroll_in_bounds();
    }

    fn set_view(&mut self, view: ViewTab) {
        if self.view != view {
            self.view = view;
            self.ensure_raw_scroll_in_bounds();
        }
    }

    fn handle_up(&mut self) {
        if self.view == ViewTab::RawBytes {
            self.scroll_raw_up(1);
        } else if self.view == ViewTab::Details {
            self.scroll_detail_up(1);
        } else {
            self.select_prev(1);
        }
    }

    fn handle_down(&mut self) {
        if self.view == ViewTab::RawBytes {
            self.scroll_raw_down(1);
        } else if self.view == ViewTab::Details {
            self.scroll_detail_down(1);
        } else {
            self.select_next(1);
        }
    }

    fn handle_page_up(&mut self) {
        if self.view == ViewTab::RawBytes {
            self.scroll_raw_up(10);
        } else if self.view == ViewTab::Details {
            self.scroll_detail_up(10);
        } else {
            self.select_prev(10);
        }
    }

    fn handle_page_down(&mut self) {
        if self.view == ViewTab::RawBytes {
            self.scroll_raw_down(10);
        } else if self.view == ViewTab::Details {
            self.scroll_detail_down(10);
        } else {
            self.select_next(10);
        }
    }

    fn handle_home(&mut self) {
        if self.view == ViewTab::RawBytes {
            self.scroll_raw_to_top();
        } else if self.view == ViewTab::Details {
            self.scroll_detail_to_top();
        } else {
            self.select_first();
        }
    }

    fn handle_end(&mut self) {
        if self.view == ViewTab::RawBytes {
            self.scroll_raw_to_bottom();
        } else if self.view == ViewTab::Details {
            self.scroll_detail_to_bottom();
        } else {
            self.select_last();
        }
    }

    fn scroll_raw_up(&mut self, lines: usize) {
        self.raw_scroll = self.raw_scroll.saturating_sub(lines);
    }

    fn scroll_raw_down(&mut self, lines: usize) {
        let max = self.max_raw_scroll();
        let next = self.raw_scroll.saturating_add(lines);
        self.raw_scroll = next.min(max);
    }

    fn scroll_raw_to_top(&mut self) {
        self.raw_scroll = 0;
    }

    fn scroll_raw_to_bottom(&mut self) {
        self.raw_scroll = self.max_raw_scroll();
    }

    fn scroll_detail_up(&mut self, lines: usize) {
        self.detail_scroll = self.detail_scroll.saturating_sub(lines);
    }

    fn scroll_detail_down(&mut self, lines: usize) {
        let max = self.max_detail_scroll();
        let next = self.detail_scroll.saturating_add(lines);
        self.detail_scroll = next.min(max);
    }

    fn scroll_detail_to_top(&mut self) {
        self.detail_scroll = 0;
    }

    fn scroll_detail_to_bottom(&mut self) {
        self.detail_scroll = self.max_detail_scroll();
    }

    fn ensure_raw_scroll_in_bounds(&mut self) {
        let max = self.max_raw_scroll();
        if self.raw_scroll > max {
            self.raw_scroll = max;
        }
    }

    fn ensure_detail_scroll_in_bounds(&mut self) {
        let max = self.max_detail_scroll();
        if self.detail_scroll > max {
            self.detail_scroll = max;
        }
    }

    fn max_raw_scroll(&self) -> usize {
        let lines = self.raw_line_count();
        if lines == 0 {
            0
        } else {
            lines.saturating_sub(self.raw_view_height)
        }
    }

    fn max_detail_scroll(&self) -> usize {
        let lines = self.detail_line_count();
        if lines == 0 {
            0
        } else {
            lines.saturating_sub(self.detail_view_height)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewTab {
    Packets,
    Details,
    RawBytes,
}

impl ViewTab {
    fn next(self) -> Self {
        match self {
            ViewTab::Packets => ViewTab::Details,
            ViewTab::Details => ViewTab::RawBytes,
            ViewTab::RawBytes => ViewTab::Packets,
        }
    }

    fn prev(self) -> Self {
        match self {
            ViewTab::Packets => ViewTab::RawBytes,
            ViewTab::Details => ViewTab::Packets,
            ViewTab::RawBytes => ViewTab::Details,
        }
    }
}
