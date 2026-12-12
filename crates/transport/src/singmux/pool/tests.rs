use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{Address, BoxStream, Tasks};
use futures_util::FutureExt as _;
use futures_util::future::join_all;
use tokio::io::{AsyncReadExt as _, duplex};
use tokio::time::{Instant, sleep, timeout};

use super::super::{MuxDialFn, SingMuxClient, SingMuxOptions};

const DIAL: Duration = Duration::from_millis(300);

#[derive(Default)]
struct Dials {
    started: AtomicUsize,
    connected: AtomicUsize,
}

impl Dials {
    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }
}

/// A client whose dials each take [`DIAL`] and then reach a peer that only reads, or are refused.
fn slow_dials(options: SingMuxOptions, refused: bool) -> (Arc<SingMuxClient>, Arc<Dials>) {
    let dials = Arc::new(Dials::default());
    let counted = dials.clone();
    let dial: MuxDialFn = Arc::new(move |_| {
        let dials = counted.clone();
        dials.started.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            sleep(DIAL).await;
            if refused {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            dials.connected.fetch_add(1, Ordering::SeqCst);
            let (near, mut far) = duplex(1 << 16);
            tokio::spawn(async move { tokio::io::copy(&mut far, &mut tokio::io::sink()).await });
            Ok(Box::new(near) as BoxStream)
        })
    });
    let tasks = Tasks::current(Default::default(), Default::default());
    (SingMuxClient::new(options, dial, tasks), dials)
}

fn capped(max_connections: usize) -> SingMuxOptions {
    SingMuxOptions {
        max_connections,
        ..SingMuxOptions::default()
    }
}

async fn open(client: &Arc<SingMuxClient>) -> io::Result<BoxStream> {
    let target = Address::new("1.2.3.4", 80);
    client.connect_tcp(&target, &Default::default()).await
}

async fn open_all(client: &Arc<SingMuxClient>, count: usize) -> Vec<io::Result<BoxStream>> {
    join_all((0..count).map(|_| open(client))).await
}

/// How many streams each pooled session has, fewest first.
fn shares(client: &SingMuxClient) -> Vec<usize> {
    let mut shares: Vec<usize> = lock(&client.pool)
        .sessions
        .iter()
        .map(|session| session.streams())
        .collect();
    shares.sort_unstable();
    shares
}

#[tokio::test(start_paused = true)]
async fn a_burst_dials_its_sessions_side_by_side() {
    let (client, dials) = slow_dials(SingMuxOptions::default(), false);
    let start = Instant::now();
    let streams = open_all(&client, 30).await;
    assert!(streams.iter().all(Result::is_ok));
    assert!(start.elapsed() < 2 * DIAL, "{:?}", start.elapsed());
    assert_eq!(dials.started(), 4);
    assert_eq!(shares(&client), [6, 8, 8, 8]);
}

#[tokio::test(start_paused = true)]
async fn a_session_takes_max_streams_else_min_streams_without_max_connections() {
    for (max_streams, min_streams, sessions) in [(3, 5, 10), (0, 5, 6)] {
        let options = SingMuxOptions {
            max_streams,
            min_streams,
            ..SingMuxOptions::default()
        };
        let (client, dials) = slow_dials(options, false);
        let streams = open_all(&client, 30).await;
        assert!(streams.iter().all(Result::is_ok));
        assert_eq!(dials.started(), sessions, "{max_streams} {min_streams}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_session_with_room_gets_no_stream_while_a_reset_on_it_is_unanswered() {
    let (client, dials) = slow_dials(SingMuxOptions::default(), false);
    let mut first = open(&client).await.unwrap();
    sleep(Duration::from_secs(2)).await;
    let _second = open(&client).await.unwrap();
    assert_eq!(dials.started(), 1);
    let err = first.read(&mut [0u8; 1]).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    let _third = open(&client).await.unwrap();
    assert_eq!(dials.started(), 2);
}

#[tokio::test(start_paused = true)]
async fn max_connections_counts_the_sessions_still_dialing() {
    let (client, dials) = slow_dials(capped(4), false);
    let start = Instant::now();
    let streams = open_all(&client, 30).await;
    assert!(streams.iter().all(Result::is_ok));
    assert!(start.elapsed() < 2 * DIAL, "{:?}", start.elapsed());
    assert_eq!(dials.started(), 4);
    assert_eq!(shares(&client), [7, 7, 8, 8]);
}

#[tokio::test(start_paused = true)]
async fn a_new_session_counts_a_stream_for_each_caller_yet_to_open_one() {
    let (client, _) = slow_dials(capped(1), false);
    let mut first = pin!(open(&client));
    let mut second = pin!(open(&client));
    assert!(first.as_mut().now_or_never().is_none());
    assert!(second.as_mut().now_or_never().is_none());
    sleep(DIAL).await;
    let _first = first.await.unwrap();
    assert_eq!(lock(&client.pool).sessions[0].streams(), 2);
    let _second = second.await.unwrap();
    assert_eq!(lock(&client.pool).sessions[0].streams(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_dial_goes_on_while_any_caller_still_waits_for_it() {
    let (client, dials) = slow_dials(capped(1), false);
    let (early, patient) = tokio::join!(timeout(DIAL / 3, open(&client)), open(&client));
    assert!(early.is_err());
    patient.unwrap();
    assert_eq!(dials.started(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_dial_every_caller_gave_up_on_leaves_no_session() {
    let (client, dials) = slow_dials(capped(1), false);
    let (first, second) = tokio::join!(
        timeout(DIAL / 3, open(&client)),
        timeout(DIAL / 2, open(&client))
    );
    assert!(first.is_err() && second.is_err());
    sleep(2 * DIAL).await;
    assert_eq!(dials.connected.load(Ordering::SeqCst), 0);
    assert!(lock(&client.pool).sessions.is_empty());
    open(&client).await.unwrap();
    assert_eq!(dials.started(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_failed_dial_fails_every_caller_that_waited_for_it() {
    let (client, dials) = slow_dials(capped(1), true);
    for stream in open_all(&client, 5).await {
        let kind = stream.err().map(|err| err.kind());
        assert_eq!(kind, Some(io::ErrorKind::ConnectionRefused));
    }
    assert_eq!(dials.started(), 2, "one dial for each attempt");
}

#[tokio::test(start_paused = true)]
async fn a_reset_during_a_dial_sends_its_callers_straight_to_a_new_one() {
    let (client, dials) = slow_dials(capped(1), false);
    let start = Instant::now();
    let (streams, ()) = tokio::join!(open_all(&client, 5), async {
        sleep(DIAL / 3).await;
        client.reset();
    });
    assert!(streams.iter().all(Result::is_ok));
    let new_dial_only = DIAL / 3 + DIAL;
    assert!(
        start.elapsed() < new_dial_only + DIAL / 3,
        "{:?}",
        start.elapsed()
    );
    assert_eq!(dials.started(), 2);
    assert_eq!(dials.connected.load(Ordering::SeqCst), 1);
    assert_eq!(lock(&client.pool).sessions.len(), 1);
}
