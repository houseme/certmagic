//! Opt-in release benchmark. See benches/README.md for the ABBA procedure.
//! The allocation counter replaces the allocator in this test binary only.

use super::{Cache, enqueue_renewals};
use crate::handshake::ClientHelloInfo;
use std::hint::black_box;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const SIZES: [usize; 2] = [1_000, 10_000];
const SAMPLES: usize = 5;

fn populate(cache: &Cache, size: usize) -> Vec<ClientHelloInfo> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let pem = key.serialize_pem();
    let mut hellos = Vec::with_capacity(size);
    for i in 0..size {
        let name = format!("host-{i:05}.bench.test");
        let mut params = rcgen::CertificateParams::new(vec![name.clone()]).unwrap();
        params.serial_number = Some((100_000 + i as u64).into());
        let leaf = params.self_signed(&key).unwrap();
        let mut cert = crate::make_certificate(leaf.pem().as_bytes(), pem.as_bytes()).unwrap();
        cert.managed = true;
        cert.issuer_key = "bench".into();
        cert.resource_name = Some(name.clone());
        cache.cache_certificate(cert);
        hellos.push(ClientHelloInfo {
            server_name: Some(name),
            signature_schemes: vec![rustls::SignatureScheme::ED25519.into()],
            ..Default::default()
        });
    }
    assert_eq!(cache.size(), size);
    hellos
}

// Measure the same selection predicate as the cache-only rustls resolver.
// Histogram space is bounded even when an older scheduler takes seconds.
fn lookups(
    cache: &Cache,
    hellos: &[ClientHelloInfo],
    ready: &Barrier,
    done: &AtomicBool,
) -> (u64, usize) {
    let mut histogram = vec![0_u64; 100_001];
    let overflow = histogram.len() - 1;
    let mut total = 0_u64;
    ready.wait();
    for hello in hellos.iter().cycle() {
        if done.load(Ordering::Acquire) {
            break;
        }
        let name = hello.sni();
        let start = Instant::now();
        let hit = cache.first_matching_where(name, |cert| {
            cert.supports_hello(hello) && cert.covers_name(name)
        });
        let ns = start.elapsed().as_nanos().min(overflow as u128) as usize;
        assert!(black_box(hit).is_some());
        histogram[ns] += 1;
        total += 1;
    }
    assert!(total >= 1_000, "insufficient concurrent lookups");
    let mut seen = 0;
    for (ns, count) in histogram.into_iter().enumerate() {
        seen += count;
        if seen >= (99 * total).div_ceil(100) {
            assert!(ns < overflow, "lookup p99 exceeded histogram range");
            return (total, ns);
        }
    }
    unreachable!()
}

fn measure(cache: &Cache, hellos: &[ClientHelloInfo], state: &str) {
    let scan = || {
        black_box(cache.maintenance_delay());
        enqueue_renewals(cache, false);
    };
    // One isolated warmup gives allocation totals per sweep. During the timed
    // samples opt out on both threads to minimize counter overhead.
    let allocations = allocation_counter::measure(scan);
    for sample in 1..=SAMPLES {
        let done = AtomicBool::new(false);
        let ready = Barrier::new(2);
        let mut sweeps = 0_u128;
        let mut elapsed = Duration::ZERO;
        let mut stats = (0, 0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                allocation_counter::opt_out(|| stats = lookups(cache, hellos, &ready, &done))
            });
            allocation_counter::opt_out(|| {
                ready.wait();
                let start = Instant::now();
                while elapsed < Duration::from_millis(250) {
                    scan();
                    sweeps += 1;
                    elapsed = start.elapsed();
                }
                done.store(true, Ordering::Release);
            });
        });
        let (reads, p99) = stats;
        assert_eq!(cache.renew_jobs.running_count(), 0);
        println!(
            "sweep,{},{state},{sample},{sweeps},{},{},{},{reads},{p99}",
            hellos.len(),
            elapsed.as_nanos() / sweeps,
            allocations.count_total,
            allocations.bytes_total,
        );
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "release benchmark with concurrent TLS cache lookups"]
async fn sweep() {
    println!(
        "\ncase,entries,state,sample,sweeps,ns_per_sweep,allocations,bytes,lookups,lookup_p99_ns"
    );
    for size in SIZES {
        let cache = Cache::new_without_maintenance(Default::default()).unwrap();
        let hellos = populate(&cache, size);
        assert_eq!(cache.maintenance_delay(), None);
        measure(&cache, &hellos, "idle");

        // No configured owner: admitted jobs fail preflight without I/O.
        // Others hit the queue limit. Frozen Tokio time keeps both backoffs
        // in force even during the slowest baseline sweep.
        enqueue_renewals(&cache, true);
        for cert in cache.all_certs() {
            let key = format!("{}/{}", cert.issuer_key(), cert.leaf_hash());
            cache.renew_jobs.wait(&key).await;
        }
        enqueue_renewals(&cache, true);
        assert_eq!(
            cache.renew_jobs.running_count(),
            0,
            "not all leaves deferred"
        );
        assert!(
            cache
                .maintenance_delay()
                .is_some_and(|delay| !delay.is_zero())
        );
        measure(&cache, &hellos, "saturated");
        cache.stop_and_wait().await;
    }
}

#[test]
#[ignore = "requires CERTMAGIC_ABBA_DIR with all four sweep CSV files"]
fn verify_abba() {
    let dir = std::path::PathBuf::from(std::env::var_os("CERTMAGIC_ABBA_DIR").unwrap());
    let files = ["A1", "B1", "B2", "A2"]
        .map(|phase| std::fs::read_to_string(dir.join(format!("{phase}.csv"))).unwrap());
    let mut phases = files.each_ref().map(|file| file.lines());
    let mut stable = true;
    let mut summary = Vec::new();
    println!("\nentries,state,metric,a1,a2,drift_pct");
    for size in SIZES {
        for state in ["idle", "saturated"] {
            let medians = phases.each_mut().map(|rows| {
                let mut metrics = [[0_u64; SAMPLES]; 4];
                for sample in 0..SAMPLES {
                    let row = rows.next().expect("missing sweep sample");
                    let prefix = format!("sweep,{size},{state},{},", sample + 1);
                    let data: Vec<u64> = row
                        .strip_prefix(&prefix)
                        .expect("mismatched workload")
                        .split(',')
                        .map(|n| n.parse().unwrap())
                        .collect();
                    let [sweeps, ns, allocations, bytes, reads, p99] = data[..] else {
                        panic!("unexpected sweep columns");
                    };
                    assert!(sweeps > 0 && ns > 0 && reads >= 1_000 && p99 > 0);
                    for (metric, value) in metrics.iter_mut().zip([ns, allocations, bytes, p99]) {
                        metric[sample] = value;
                    }
                }
                metrics.map(|mut values| {
                    values.sort_unstable();
                    values[SAMPLES / 2]
                })
            });
            for (index, name) in ["ns_per_sweep", "allocations", "bytes", "lookup_p99_ns"]
                .into_iter()
                .enumerate()
            {
                let [a1, b1, b2, a2] = medians.map(|metrics| metrics[index]);
                assert!(a1 > 0, "zero baseline for {name}");
                let drift = (a2 as f64 / a1 as f64 - 1.0) * 100.0;
                println!("{size},{state},{name},{a1},{a2},{drift:.2}");
                stable &= u128::from(a1.abs_diff(a2)) * 10 <= u128::from(a1);
                summary.push((
                    size,
                    state,
                    name,
                    (a1 as f64 + a2 as f64) / 2.0,
                    (b1 as f64 + b2 as f64) / 2.0,
                ));
            }
        }
    }
    assert!(
        phases.iter_mut().all(|rows| rows.next().is_none()),
        "unexpected extra samples"
    );
    assert!(
        stable,
        "baseline drift exceeded 10%, repeat the complete ABBA sequence"
    );
    println!("entries,state,metric,baseline,candidate,change_pct");
    for (size, state, name, baseline, candidate) in summary {
        let change = (candidate / baseline - 1.0) * 100.0;
        println!("{size},{state},{name},{baseline},{candidate},{change:.2}");
    }
}
