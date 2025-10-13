mod app;
mod input;
mod packets;
mod ui;

use crate::app::{App, InputEvent};
use crate::input::spawn_input_listener;
use crate::packets::{CapturedPacket, describe_packet};
use crate::ui::{draw, restore_terminal, setup_terminal};
use anyhow::{Context as _, Result};
use aya::maps::{MapData, ring_buf::RingBuf};
use aya::programs::{Xdp, XdpFlags};
use clap::Parser;
use log::{debug, warn};
use tcpdump_common::user::PacketEventExt as _;
use tokio::{signal, sync::mpsc, task};

#[derive(Debug, Parser)]
struct Opt {
    #[clap(short, long, default_value = "enp0s1")]
    iface: String,

    #[clap(long)]
    port: Option<u16>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let opt = Opt::parse();

    env_logger::init();

    bump_memlock_rlimit();

    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/tcpdump"
    )))?;
    setup_logger(&mut ebpf).await;

    let ring_buf_map = ebpf.take_map("EVENTS").context("EVENTS map not found")?;
    let ring_buf = RingBuf::try_from(ring_buf_map)?;

    let Opt { iface, port } = opt;
    let program: &mut Xdp = ebpf.program_mut("tcpdump").unwrap().try_into()?;
    program.load()?;
    program.attach(&iface, XdpFlags::default()).context(
        "failed to attach the XDP program with default flags - try changing XdpFlags::default() to XdpFlags::SKB_MODE",
    )?;

    let ring_buf =
        tokio::io::unix::AsyncFd::with_interest(ring_buf, tokio::io::Interest::READABLE)?;

    let (packet_tx, packet_rx) = mpsc::channel::<CapturedPacket>(1024);

    let reader_handle = spawn_packet_reader(ring_buf, packet_tx.clone());
    drop(packet_tx);

    let mut terminal = setup_terminal()?;
    let input_rx = spawn_input_listener();
    let app_result = run_app(&mut terminal, packet_rx, input_rx, port).await;
    restore_terminal(&mut terminal)?;

    reader_handle.abort();
    if let Err(err) = reader_handle.await
        && !err.is_cancelled()
    {
        warn!("packet reader task failed: {err}");
    }

    app_result
}

fn bump_memlock_rlimit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }
}

async fn setup_logger(ebpf: &mut aya::Ebpf) {
    if let Ok(logger) = aya_log::EbpfLogger::init(ebpf) {
        match tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE) {
            Ok(mut logger) => {
                tokio::task::spawn(async move {
                    loop {
                        let mut guard = match logger.readable_mut().await {
                            Ok(g) => g,
                            Err(_) => break,
                        };
                        guard.get_inner_mut().flush();
                        guard.clear_ready();
                    }
                });
            }
            Err(err) => warn!("failed to setup async logger: {err}"),
        }
    }
}

fn spawn_packet_reader(
    mut ring_buf: tokio::io::unix::AsyncFd<RingBuf<MapData>>,
    tx: mpsc::Sender<CapturedPacket>,
) -> task::JoinHandle<Result<(), anyhow::Error>> {
    task::spawn(async move {
        loop {
            let mut guard = match ring_buf.readable_mut().await {
                Ok(g) => g,
                Err(err) => return Err(err.into()),
            };
            {
                let ring_buf = guard.get_inner_mut();
                while let Some(event) = ring_buf.next() {
                    if let Some(packet) = event.packet_event() {
                        let payload = packet.payload();
                        debug!("raw packet: {:02x?}", payload);
                        match describe_packet(payload) {
                            Ok(parsed) => {
                                if tx.send(parsed).await.is_err() {
                                    return Ok(());
                                }
                            }
                            Err(err) => {
                                warn!("failed to analyze packet (len={}): {err}", payload.len())
                            }
                        }
                    }
                }
            }
            guard.clear_ready();
        }
    })
}

async fn run_app(
    terminal: &mut ui::CrosstermTerminal,
    mut packet_rx: mpsc::Receiver<CapturedPacket>,
    mut input_rx: mpsc::UnboundedReceiver<InputEvent>,
    initial_port: Option<u16>,
) -> Result<()> {
    let mut app = App::new();
    if let Some(port) = initial_port {
        app.filter_mut().set_port(Some(port));
    }
    let mut ctrl_c = Box::pin(signal::ctrl_c());
    let mut packets_closed = false;
    let mut input_closed = false;

    loop {
        terminal.draw(|frame| draw(frame, &app))?;

        if packets_closed && input_closed {
            break;
        }

        tokio::select! {
            _ = &mut ctrl_c => break,
            maybe_packet = packet_rx.recv(), if !packets_closed => match maybe_packet {
                Some(packet) => app.on_packet(packet),
                None => packets_closed = true,
            },
            maybe_event = input_rx.recv(), if !input_closed => match maybe_event {
                Some(event) => {
                    if app.handle_input(event) {
                        break;
                    }
                }
                None => input_closed = true,
            },
        }
    }

    Ok(())
}
