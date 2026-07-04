#![no_std]
#![no_main]

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::macros::{map, xdp};
use aya_ebpf::maps::Array;
use aya_ebpf::programs::XdpContext;
use aya_log_ebpf::info;
use ubf_common::UpdatableBloomFilter;
use ubf_ebpf::{TCP_FLAG_ACK, TCP_FLAG_SYN, eth_hdr, hash_flow, ipv4_hdr, now_ms, tcp_hdr};

include!(concat!(env!("OUT_DIR"), "/config.rs"));

#[map]
static UBF_ARRAY: Array<UpdatableBloomFilter> = Array::with_max_entries(MAX_ENTRIES, 0);

#[xdp]
pub fn ubf(ctx: XdpContext) -> u32 {
    match perform(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

fn perform(ctx: XdpContext) -> Result<u32, u32> {
    let eth = match eth_hdr(&ctx) {
        Some(h) => h,
        None => return Ok(xdp_action::XDP_PASS),
    };

    let ip = match ipv4_hdr(&ctx, eth) {
        Some(h) => h,
        None => return Ok(xdp_action::XDP_PASS),
    };

    let tcp = match tcp_hdr(&ctx, ip) {
        Some(h) => h,
        None => return Ok(xdp_action::XDP_PASS),
    };

    let tcp_flags = (u16::from_be(tcp.offset_flags) & 0x003f) as u8;

    if tcp_flags == TCP_FLAG_SYN {
        let idx = hash_flow(ip.src, ip.dst, tcp.dport, MAX_ENTRIES);
        let now = now_ms();
        let mut should_drop = false;

        let new_entry = match UBF_ARRAY.get(idx) {
            Some(entry) if entry.counter == 0 => {
                info!(&ctx, "SYN idx={} new entry", idx);
                UpdatableBloomFilter {
                    counter: 1,
                    timestamp: now,
                }
            }
            Some(entry) if entry.counter == 1 => {
                let age = now.saturating_sub(entry.timestamp);
                if age < EPOCH_TIME_MS {
                    info!(&ctx, "SYN idx={} second syn, marking flood", idx);
                    UpdatableBloomFilter {
                        counter: 2,
                        timestamp: now,
                    }
                } else {
                    info!(&ctx, "SYN idx={} expired, resetting", idx);
                    UpdatableBloomFilter {
                        counter: 1,
                        timestamp: now,
                    }
                }
            }
            Some(entry) if entry.counter >= 2 => {
                let age = now.saturating_sub(entry.timestamp);
                if age < EPOCH_TIME_MS {
                    info!(&ctx, "SYN idx={} flood drop age={}", idx, age);
                    should_drop = true;
                    UpdatableBloomFilter {
                        counter: entry.counter.saturating_add(1),
                        timestamp: now,
                    }
                } else {
                    info!(&ctx, "SYN idx={} flood expired, resetting", idx);
                    UpdatableBloomFilter {
                        counter: 1,
                        timestamp: now,
                    }
                }
            }
            Some(_) => UpdatableBloomFilter {
                counter: 1,
                timestamp: now,
            },
            None => UpdatableBloomFilter {
                counter: 1,
                timestamp: now,
            },
        };

        let _ = UBF_ARRAY.set(idx, &new_entry, 0);
        if should_drop {
            return Ok(xdp_action::XDP_DROP);
        }
    }

    if tcp_flags == TCP_FLAG_ACK {
        let idx = hash_flow(ip.src, ip.dst, tcp.dport, MAX_ENTRIES);

        if let Some(entry) = UBF_ARRAY.get(idx) {
            if entry.counter == 1 {
                info!(&ctx, "ACK idx={} handshake ok, clearing", idx);
                let cleared = UpdatableBloomFilter {
                    counter: 0,
                    timestamp: 0,
                };
                let _ = UBF_ARRAY.set(idx, &cleared, 0);
            } else {
                info!(
                    &ctx,
                    "ACK idx={} counter={} not clearing", idx, entry.counter
                );
            }
        }
    }

    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"MIT\0";
