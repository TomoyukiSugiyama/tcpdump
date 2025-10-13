use crate::app::{App, ViewTab};
use crate::packets::{DetailEntry, SummaryRow, format_hexdump};
use anyhow::Result;
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    prelude::Line,
    style::{Color, Modifier, Style},
    text::Span,
    widgets::{Block, Borders, Cell as TuiCell, Paragraph, Row, Table, TableState, Wrap},
};
use std::io::Stdout;

pub(crate) type CrosstermTerminal = Terminal<CrosstermBackend<Stdout>>;

pub(crate) fn setup_terminal() -> Result<CrosstermTerminal> {
    crossterm::terminal::enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    crossterm::execute!(stdout, crossterm::terminal::EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.hide_cursor()?;
    terminal.clear()?;
    Ok(terminal)
}

pub(crate) fn restore_terminal(terminal: &mut CrosstermTerminal) -> Result<()> {
    terminal.show_cursor()?;
    crossterm::execute!(
        terminal.backend_mut(),
        crossterm::terminal::LeaveAlternateScreen
    )?;
    crossterm::terminal::disable_raw_mode()?;
    Ok(())
}

pub(crate) fn draw(frame: &mut Frame<'_>, app: &mut App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(40),
            Constraint::Percentage(30),
            Constraint::Percentage(30),
        ])
        .split(frame.size());

    let view = app.view();

    draw_packets(frame, chunks[0], &*app, view == ViewTab::Packets);
    draw_details(frame, chunks[1], app, view == ViewTab::Details);
    draw_raw(frame, chunks[2], app, view == ViewTab::RawBytes);
}

fn draw_packets(frame: &mut Frame<'_>, area: Rect, app: &App, focused: bool) {
    let view_capacity = area.height.saturating_sub(3).max(1) as usize;
    let start = app.summary_start(view_capacity);
    let mut title = String::from("Packets");
    if let Some(input) = app.filter_input() {
        if input.is_empty() {
            title.push_str(" (filter: <clear>)");
        } else {
            title.push_str(&format!(" (filter: {}_)", input));
        }
    } else if let Some(port) = app.filter_port() {
        title.push_str(&format!(" (port={})", port));
    }
    let rows: Vec<Row> = app
        .packets()
        .iter()
        .enumerate()
        .skip(start)
        .map(|(idx, packet)| {
            let summary: &SummaryRow = &packet.summary;
            Row::new(vec![
                TuiCell::from(summary.cached_time.clone()),
                TuiCell::from(summary.source.clone()),
                TuiCell::from(summary.destination.clone()),
                TuiCell::from(summary.protocol.clone()),
                TuiCell::from(summary.length.to_string()),
                TuiCell::from(summary.info.clone()),
            ])
            .style(if Some(idx) == app.selected() {
                Style::default().add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            })
        })
        .collect();

    let header = Row::new(vec![
        TuiCell::from("Time"),
        TuiCell::from("Source"),
        TuiCell::from("Destination"),
        TuiCell::from("Protocol"),
        TuiCell::from("Length"),
        TuiCell::from("Info"),
    ]);

    let mut block = Block::default().borders(Borders::ALL).title(title);
    if focused {
        block = block.border_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );
    }

    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(block)
    .highlight_style(
        Style::default()
            .bg(Color::Cyan)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");

    let mut table_state = TableState::default();
    if let Some(selected) = app.selected()
        && selected >= start
    {
        table_state.select(Some(selected - start));
    }

    frame.render_stateful_widget(table, area, &mut table_state);
}

fn draw_details(frame: &mut Frame<'_>, area: Rect, app: &mut App, focused: bool) {
    let lines: Vec<Line> = match app.current_packet() {
        Some(packet) => packet
            .details
            .iter()
            .map(|entry: &DetailEntry| {
                let label = format!("{}:", entry.label);
                Line::from(vec![
                    Span::styled(
                        format!("{:<18}", label),
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(entry.value.clone()),
                ])
            })
            .collect(),
        None => vec![Line::from("Waiting for packets...")],
    };

    let inner_height = area.height.saturating_sub(2) as usize;
    app.set_detail_view_height(inner_height.max(1));

    let mut block = Block::default().borders(Borders::ALL).title("Details");
    if focused {
        block = block.border_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );
    }

    let scroll_y = app.detail_scroll().min(u16::MAX as usize) as u16;

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0));

    frame.render_widget(paragraph, area);
}

fn draw_raw(frame: &mut Frame<'_>, area: Rect, app: &mut App, focused: bool) {
    let dump = match app.current_packet() {
        Some(packet) => format_hexdump(&packet.raw),
        None => String::from(""),
    };

    let inner_height = area.height.saturating_sub(2) as usize;
    app.set_raw_view_height(inner_height.max(1));

    let scroll_y = app.raw_scroll().min(u16::MAX as usize) as u16;

    let mut block = Block::default().borders(Borders::ALL).title("Raw Bytes");
    if focused {
        block = block.border_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );
    }

    let paragraph = Paragraph::new(dump)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0));

    frame.render_widget(paragraph, area);
}
