//! Deterministic `TestClock` unit tests for the `2 Mbps` lock-free atomic token-bucket
//! soft-throttler (`F6-04`), sharded allocation table, 10-second usage batch delta flushing,
//! and `< 100 ms` entity revocation SLA.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use tokio::net::UdpSocket;
use velpane_relay::table::{
    AllocationOpError, ClientSink, ClientTransport, ClientTuple, NewAllocationParams,
    ShardedAllocationTable,
};
use velpane_relay::usage::flush_usage_once;
use velpane_relay::{
    AtomicTokenBucket, Clock, DEFAULT_VIDEO_SOFT_THROTTLE_BPS, DropReason, InMemoryUsageReporter,
    RelayMetrics, RelayUdpSocket, TestClock, TrafficClass, UsageSyncDirective,
};

#[test]
fn token_bucket_shapes_sustained_stream_to_2_mbps_deterministically() {
    let clock = TestClock::at_unix_secs(1_800_000_000);
    let bucket = AtomicTokenBucket::new(DEFAULT_VIDEO_SOFT_THROTTLE_BPS); // 2,000,000 bps = 250,000 B/s

    // Initial 100 ms burst window = 25,000 bytes.
    // Sending 25 x 1,000-byte frames at t=0 succeeds; the 26th frame is shed immediately.
    let mut initial_admitted = 0usize;
    for _ in 0..40 {
        if bucket.try_consume(1_000, clock.now_monotonic_us()) {
            initial_admitted += 1_000;
        }
    }
    assert_eq!(initial_admitted, 25_000);

    // Simulate 4 full seconds in 1 ms steps attempting 2,000 B/ms (16 Mbps demand).
    // Expected refill over 4,000 ms at 250,000 B/s = exactly 1,000,000 bytes!
    let mut sustained_admitted = 0usize;
    for _ in 0..4_000 {
        clock.advance_ms(1);
        let now_us = clock.now_monotonic_us();
        for _ in 0..2 {
            if bucket.try_consume(1_000, now_us) {
                sustained_admitted += 1_000;
            }
        }
    }
    assert!(
        (998_000..=1_002_000).contains(&sustained_admitted),
        "expected ~1,000,000 bytes over 4s at 2 Mbps, got {sustained_admitted}"
    );

    // Long idle period (60s) must cap tokens strictly at burst capacity (25,000 B), never unbounded.
    clock.advance_secs(60);
    let mut post_idle = 0usize;
    for _ in 0..50 {
        if bucket.try_consume(1_000, clock.now_monotonic_us()) {
            post_idle += 1_000;
        }
    }
    assert_eq!(post_idle, 25_000);

    // Packet larger than entire burst capacity is always rejected cleanly.
    clock.advance_secs(5);
    assert!(!bucket.try_consume(100_000, clock.now_monotonic_us()));
}

#[tokio::test]
async fn over_quota_throttles_video_to_2mbps_while_interactive_passes_unthrottled() {
    let clock = Arc::new(TestClock::at_unix_secs(1_800_000_000));
    let metrics = Arc::new(RelayMetrics::new());
    let table = ShardedAllocationTable::new(
        1024,
        DEFAULT_VIDEO_SOFT_THROTTLE_BPS,
        clock.clone(),
        metrics.clone(),
    );

    let entity = table.get_or_create_entity("ent_quota_user");

    // 1. Under quota: 200 x 1,200-byte Video packets pass 100% unthrottled at t=0.
    for _ in 0..200 {
        assert!(entity.check_fast_path_admission(
            None,
            TrafficClass::Video,
            1_200,
            clock.now_monotonic_us(),
            &metrics,
        ));
    }
    assert_eq!(metrics.dropped_packets(DropReason::Throttle), 0);

    // 2. Mark entity over quota: Video gets throttled after 25,000 B burst, while Interactive
    //    (PTY / Audio / Agent / Control / Input) passes 100% unthrottled!
    table.set_entity_over_quota("ent_quota_user", true, None);

    let mut video_passed = 0usize;
    let mut interactive_passed = 0usize;
    for _ in 0..200 {
        if entity.check_fast_path_admission(
            None,
            TrafficClass::Video,
            1_000,
            clock.now_monotonic_us(),
            &metrics,
        ) {
            video_passed += 1;
        }
        if entity.check_fast_path_admission(
            None,
            TrafficClass::Interactive,
            1_000,
            clock.now_monotonic_us(),
            &metrics,
        ) {
            interactive_passed += 1;
        }
    }

    assert_eq!(video_passed, 25); // 25,000 B burst cap
    assert_eq!(interactive_passed, 200); // 100% of PTY/Audio/Agent packets admitted!
    assert_eq!(metrics.dropped_packets(DropReason::Throttle), 175);
}

#[tokio::test]
async fn an_untagged_channel_keeps_room_for_shaped_video_and_everything_next_to_it() {
    let clock = Arc::new(TestClock::at_unix_secs(1_800_000_000));
    let metrics = Arc::new(RelayMetrics::new());
    let table = ShardedAllocationTable::new(
        1024,
        DEFAULT_VIDEO_SOFT_THROTTLE_BPS,
        clock.clone(),
        metrics.clone(),
    );
    let entity = table.get_or_create_entity("ent_browser");
    table.set_entity_over_quota("ent_browser", true, None);
    let admit = |bytes: usize| {
        entity.check_fast_path_admission(
            None,
            TrafficClass::default(),
            bytes,
            clock.now_monotonic_us(),
            &metrics,
        )
    };

    // Ten seconds of a client whose sender holds the picture at 2 Mbps (25,000 B every 100 ms,
    // one 60,000 B keyframe a second) while sound and terminal output add about 0.4 Mbps.
    for tick in 0..100 {
        let picture = if tick % 10 == 0 { 60_000 } else { 21_000 };
        for _ in 0..picture / 1_000 {
            assert!(admit(1_000), "picture lost at tick {tick}");
        }
        for _ in 0..10 {
            assert!(admit(500), "sound or terminal lost at tick {tick}");
        }
        clock.advance_ms(100);
    }

    // A sender that ignores the limit is still held near it: 20 Mbps offered, 3 Mbps forwarded.
    let mut forwarded = 0usize;
    for _ in 0..100 {
        for _ in 0..250 {
            if admit(1_000) {
                forwarded += 1_000;
            }
        }
        clock.advance_ms(100);
    }
    assert!(
        (3_600_000..=4_200_000).contains(&forwarded),
        "forwarded {forwarded} bytes in ten seconds"
    );

    // A changed video limit moves the untagged one with it.
    table.set_entity_over_quota("ent_browser", true, Some(4_000_000));
    assert_eq!(entity.video_bucket.rate_bps(), 4_000_000);
    clock.advance_secs(2);
    let burst = (0..2_000).filter(|_| admit(1_000)).count();
    assert_eq!(burst, 750);
}

#[tokio::test]
async fn sharded_table_revokes_128_allocations_under_100ms_and_isolates_other_entities() {
    let clock = Arc::new(TestClock::at_unix_secs(1_800_000_000));
    let metrics = Arc::new(RelayMetrics::new());
    let table = ShardedAllocationTable::new(
        2048,
        DEFAULT_VIDEO_SOFT_THROTTLE_BPS,
        clock.clone(),
        metrics.clone(),
    );

    let shared_sock = Arc::new(RelayUdpSocket::Os(
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ));
    let relayed_addr = shared_sock.local_addr().unwrap();
    let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 50000);

    // Create 128 allocations + bound fast-path channels for `ent_revoked` across shards
    let mut revoked_tuples = Vec::with_capacity(128);
    for i in 0..128u16 {
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10_000 + i);
        let tuple = ClientTuple {
            transport: if i % 2 == 0 {
                ClientTransport::Udp
            } else {
                ClientTransport::Tcp
            },
            client_addr,
        };
        let sink = ClientSink::Udp {
            socket: Arc::clone(&shared_sock),
            client_addr,
        };
        table
            .insert_allocation(NewAllocationParams {
                tuple,
                username: "1800003600:ent_revoked".to_owned(),
                billing_entity_id: "ent_revoked".to_owned(),
                credential_expiry_unix: Some(1_800_003_600),
                lifetime_secs: 600,
                relay_socket: Arc::clone(&shared_sock),
                relayed_addr,
                client_sink: sink,
            })
            .unwrap();
        table
            .bind_channel(
                tuple,
                "1800003600:ent_revoked",
                0x4001,
                peer_addr,
                TrafficClass::Video,
            )
            .unwrap();
        revoked_tuples.push(tuple);
    }

    // Create 32 allocations for an unaffected active entity `ent_keep`
    let mut active_tuples = Vec::with_capacity(32);
    for i in 0..32u16 {
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 20_000 + i);
        let tuple = ClientTuple {
            transport: ClientTransport::Udp,
            client_addr,
        };
        let sink = ClientSink::Udp {
            socket: Arc::clone(&shared_sock),
            client_addr,
        };
        table
            .insert_allocation(NewAllocationParams {
                tuple,
                username: "1800003600:ent_keep".to_owned(),
                billing_entity_id: "ent_keep".to_owned(),
                credential_expiry_unix: Some(1_800_003_600),
                lifetime_secs: 600,
                relay_socket: Arc::clone(&shared_sock),
                relayed_addr,
                client_sink: sink,
            })
            .unwrap();
        table
            .bind_channel(
                tuple,
                "1800003600:ent_keep",
                0x4002,
                peer_addr,
                TrafficClass::Video,
            )
            .unwrap();
        active_tuples.push(tuple);
    }

    assert_eq!(table.active_allocations(), 160);

    // Measure real wall-clock execution time of revoking 128 allocations across all 64 shards
    let wall_start = Instant::now();
    let (closed, _clock_us) = table.revoke_entity("ent_revoked", None);
    let wall_elapsed = wall_start.elapsed();

    assert_eq!(closed, 128);
    assert!(
        wall_elapsed.as_millis() < 100,
        "revocation must complete in < 100ms, took {wall_elapsed:?}"
    );
    assert_eq!(table.active_allocations(), 32);

    let now_ns = clock.now_monotonic_ns();
    for tup in revoked_tuples {
        assert!(table.lookup_fast_channel(tup, 0x4001, now_ns).is_none());
        assert!(table.get_allocation(tup).is_none());
    }
    for tup in active_tuples {
        assert!(table.lookup_fast_channel(tup, 0x4002, now_ns).is_some());
    }

    // Re-allocation attempt by revoked entity must be rejected immediately
    let retry_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30_001);
    let retry_tuple = ClientTuple {
        transport: ClientTransport::Udp,
        client_addr: retry_addr,
    };
    let res = table.insert_allocation(NewAllocationParams {
        tuple: retry_tuple,
        username: "1800003600:ent_revoked".to_owned(),
        billing_entity_id: "ent_revoked".to_owned(),
        credential_expiry_unix: Some(1_800_003_600),
        lifetime_secs: 600,
        relay_socket: Arc::clone(&shared_sock),
        relayed_addr,
        client_sink: ClientSink::Udp {
            socket: shared_sock,
            client_addr: retry_addr,
        },
    });
    assert_eq!(res.unwrap_err(), AllocationOpError::EntityRevoked);
}

#[tokio::test]
async fn channel_bind_conflicts_expiry_and_usage_batch_requeue_work_correctly() {
    let clock = Arc::new(TestClock::at_unix_secs(1_800_000_000));
    let metrics = Arc::new(RelayMetrics::new());
    let table = ShardedAllocationTable::new(
        128,
        DEFAULT_VIDEO_SOFT_THROTTLE_BPS,
        clock.clone(),
        metrics.clone(),
    );

    let sock = Arc::new(RelayUdpSocket::Os(
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ));
    let relayed = sock.local_addr().unwrap();
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_111);
    let tuple = ClientTuple {
        transport: ClientTransport::Udp,
        client_addr,
    };
    let alloc = table
        .insert_allocation(NewAllocationParams {
            tuple,
            username: "1800003600:ent_usage".to_owned(),
            billing_entity_id: "ent_usage".to_owned(),
            credential_expiry_unix: Some(1_800_003_600),
            lifetime_secs: 600,
            relay_socket: Arc::clone(&sock),
            relayed_addr: relayed,
            client_sink: ClientSink::Udp {
                socket: sock,
                client_addr,
            },
        })
        .unwrap();

    let peer_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 9001);
    let peer_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)), 9002);

    // Valid bind + idempotent refresh
    table
        .bind_channel(
            tuple,
            "1800003600:ent_usage",
            0x4100,
            peer_a,
            TrafficClass::Video,
        )
        .unwrap();
    table
        .bind_channel(
            tuple,
            "1800003600:ent_usage",
            0x4100,
            peer_a,
            TrafficClass::Video,
        )
        .unwrap();

    // RFC 8656 conflict 1: same channel number to different peer address
    assert_eq!(
        table.bind_channel(
            tuple,
            "1800003600:ent_usage",
            0x4100,
            peer_b,
            TrafficClass::Video
        ),
        Err(AllocationOpError::ChannelConflict)
    );
    // RFC 8656 conflict 2: different channel number to already-bound peer address
    assert_eq!(
        table.bind_channel(
            tuple,
            "1800003600:ent_usage",
            0x4101,
            peer_a,
            TrafficClass::Video
        ),
        Err(AllocationOpError::ChannelConflict)
    );
    // Wrong username rejected with 441 WrongCredentials
    assert_eq!(
        table.refresh_allocation(tuple, "1800003600:ent_impostor", Some(600)),
        Err(AllocationOpError::WrongCredentials)
    );

    // Record usage, simulate transient upstream collector failure -> deltas preserved, then succeed!
    alloc.entity.record_forwarded(14_000, 13_600);
    let reporter = InMemoryUsageReporter::new();
    reporter.fail_next_report();
    assert!(
        flush_usage_once(&table, &metrics, clock.as_ref(), "us-east", 10, &reporter)
            .await
            .is_err()
    );
    assert!(reporter.recorded_batches().is_empty());

    // Next flush succeeds and applies `over_quota_entities` directive!
    reporter.set_directive(UsageSyncDirective {
        over_quota_entities: vec!["ent_usage".to_owned()],
        cleared_quota_entities: Vec::new(),
        revoked_entities: Vec::new(),
        revoked_credentials_through_unix: None,
    });
    let flushed = flush_usage_once(&table, &metrics, clock.as_ref(), "us-east", 10, &reporter)
        .await
        .unwrap();
    assert_eq!(flushed, 1);
    let batches = reporter.recorded_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].entries[0].ingress_bytes, 14_000);
    assert_eq!(batches[0].entries[0].egress_bytes, 13_600);
    assert!(
        alloc
            .entity
            .over_quota
            .load(std::sync::atomic::Ordering::Acquire)
    );

    // Advance past 600s allocation lifetime -> reaped cleanly
    clock.advance_secs(601);
    assert_eq!(table.reap_expired(), 1);
    assert_eq!(table.active_allocations(), 0);
}

#[tokio::test]
async fn table_quota_caps_refresh_lifetime_and_revoked_admission_branches() {
    let clock = Arc::new(TestClock::at_unix_secs(1_800_000_000));
    let metrics = Arc::new(RelayMetrics::new());
    // Max 1 allocation + 0 throttle_bps (exercises default fallback)
    let table = ShardedAllocationTable::new(1, 0, clock.clone(), metrics.clone());
    assert!(format!("{table:?}").contains("ShardedAllocationTable"));

    let sock = Arc::new(RelayUdpSocket::Os(
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ));
    let relayed = sock.local_addr().unwrap();
    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51_001);
    let tup1 = ClientTuple {
        transport: ClientTransport::Udp,
        client_addr: addr1,
    };
    let sink1 = ClientSink::Udp {
        socket: Arc::clone(&sock),
        client_addr: addr1,
    };
    assert!(format!("{sink1:?}").contains("ClientSink::Udp"));

    // Operations on missing tuple return NotFound / false
    assert!(!table.remove_allocation(tup1));
    assert_eq!(
        table.refresh_allocation(tup1, "u1", Some(300)),
        Err(AllocationOpError::NotFound)
    );
    assert_eq!(
        table.bind_channel(tup1, "u1", 0x4001, relayed, TrafficClass::Video),
        Err(AllocationOpError::NotFound)
    );

    let alloc = table
        .insert_allocation(NewAllocationParams {
            tuple: tup1,
            username: "u1".to_owned(),
            billing_entity_id: "ent_cap".to_owned(),
            credential_expiry_unix: None,
            lifetime_secs: 120,
            relay_socket: Arc::clone(&sock),
            relayed_addr: relayed,
            client_sink: sink1.clone(),
        })
        .unwrap();

    // Duplicate active tuple -> AllocationMismatch
    assert_eq!(
        table
            .insert_allocation(NewAllocationParams {
                tuple: tup1,
                username: "u1".to_owned(),
                billing_entity_id: "ent_cap".to_owned(),
                credential_expiry_unix: None,
                lifetime_secs: 120,
                relay_socket: Arc::clone(&sock),
                relayed_addr: relayed,
                client_sink: sink1.clone(),
            })
            .unwrap_err(),
        AllocationOpError::AllocationMismatch
    );

    // Second distinct tuple exceeds max_allocations=1 -> QuotaReached
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51_002);
    let tup2 = ClientTuple {
        transport: ClientTransport::Udp,
        client_addr: addr2,
    };
    assert_eq!(
        table
            .insert_allocation(NewAllocationParams {
                tuple: tup2,
                username: "u2".to_owned(),
                billing_entity_id: "ent_other".to_owned(),
                credential_expiry_unix: None,
                lifetime_secs: 120,
                relay_socket: Arc::clone(&sock),
                relayed_addr: relayed,
                client_sink: sink1,
            })
            .unwrap_err(),
        AllocationOpError::QuotaReached
    );

    // Positive non-zero refresh + permission wrong-creds & >64 permission quota cap
    assert_eq!(table.refresh_allocation(tup1, "u1", Some(300)), Ok(300));
    assert_eq!(
        table.create_permissions(tup1, "wrong_user", &[IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        Err(AllocationOpError::WrongCredentials)
    );
    let many_ips: Vec<IpAddr> = (0..65u8)
        .map(|i| IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)))
        .collect();
    assert_eq!(
        table.create_permissions(tup1, "u1", &many_ips),
        Err(AllocationOpError::QuotaReached)
    );
    assert_eq!(
        table.bind_channel(tup1, "wrong_user", 0x4001, relayed, TrafficClass::Video),
        Err(AllocationOpError::WrongCredentials)
    );

    // Revoke entity -> check_fast_path_admission increments DropReason::Revoked
    let _ = table.revoke_entity("ent_cap", None);
    assert!(!alloc.entity.check_fast_path_admission(
        None,
        TrafficClass::Interactive,
        64,
        clock.now_monotonic_us(),
        &metrics,
    ));
    assert_eq!(metrics.dropped_packets(DropReason::Revoked), 1);
}

#[tokio::test]
async fn a_revocation_covers_the_credentials_issued_so_far_and_not_later_ones() {
    let clock = Arc::new(TestClock::at_unix_secs(1_800_000_000));
    let table = ShardedAllocationTable::new(
        64,
        DEFAULT_VIDEO_SOFT_THROTTLE_BPS,
        clock.clone(),
        Arc::new(RelayMetrics::new()),
    );
    let sock = Arc::new(RelayUdpSocket::Os(
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ));
    let allocate = |port: u16, expiry: u64| {
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        table.insert_allocation(NewAllocationParams {
            tuple: ClientTuple {
                transport: ClientTransport::Udp,
                client_addr,
            },
            username: format!("{expiry}:ent_back"),
            billing_entity_id: "ent_back".to_owned(),
            credential_expiry_unix: Some(expiry),
            lifetime_secs: 600,
            relay_socket: Arc::clone(&sock),
            relayed_addr: client_addr,
            client_sink: ClientSink::Udp {
                socket: Arc::clone(&sock),
                client_addr,
            },
        })
    };
    let issued_now = 1_800_043_200;
    let old = allocate(30_001, issued_now).unwrap();

    assert_eq!(table.revoke_entity("ent_back", Some(issued_now)).0, 1);
    assert!(!old.is_active(clock.now_monotonic_ns()));
    assert_eq!(
        allocate(30_002, issued_now).unwrap_err(),
        AllocationOpError::EntityRevoked
    );
    assert!(table.is_entity_revoked("ent_back", None));

    // Entitled again: a credential issued a second later works, and repeating the revocation
    // of the earlier ones leaves it alone.
    let fresh = allocate(30_002, issued_now + 1).unwrap();
    assert_eq!(table.revoke_entity("ent_back", Some(issued_now)).0, 0);
    assert!(fresh.is_active(clock.now_monotonic_ns()));

    // A revocation without a limit covers everything, and a narrower one does not weaken it.
    assert_eq!(table.revoke_entity("ent_back", None).0, 1);
    table.revoke_entity("ent_back", Some(issued_now));
    assert!(table.is_entity_revoked("ent_back", Some(u64::MAX - 1)));
}
