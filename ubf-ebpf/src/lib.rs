#![no_std]

use aya_ebpf::programs::XdpContext;
use aya_ebpf_bindings::helpers::bpf_ktime_get_ns;
use core::mem::size_of;

/// EtherType value for IPv4 packets.
///
/// Examples:
/// - `0x0800` = IPv4
/// - `0x0806` = ARP
/// - `0x86dd` = IPv6
pub const ETH_P_IP: u16 = 0x0800;

/// IP protocol number for TCP.
///
/// Examples:
/// - `6` = TCP
/// - `17` = UDP
/// - `1` = ICMP
pub const IPPROTO_TCP: u8 = 6;

/// TCP SYN flag (exact match, no ACK).
pub const TCP_FLAG_SYN: u8 = 0x02;

/// TCP ACK flag (exact match, no SYN).
pub const TCP_FLAG_ACK: u8 = 0x10;

/// TCP FIN flag (exact match, no ACK).
pub const TCP_FLAG_FIN: u8 = 0x01;

/// Ethernet frame header (14 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EthHdr {
    /// Destination MAC address.
    ///
    /// Example: `[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]`
    pub dst: [u8; 6],
    /// Source MAC address.
    ///
    /// Example: `[0x52, 0x54, 0x00, 0xab, 0xcd, 0xef]`
    pub src: [u8; 6],
    /// EtherType indicating the encapsulated protocol.
    ///
    /// Examples:
    /// - `0x0800` = IPv4
    /// - `0x0806` = ARP
    /// - `0x86dd` = IPv6
    pub ether_type: u16,
}

/// IPv4 header (minimum 20 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ip4Hdr {
    /// Version (4 bits) and internet header length (4 bits) packed into one byte.
    ///
    /// Example: `0x45` means version 4 and IHL 5 (5 * 4 = 20 bytes header).
    pub ver_ihl: u8,
    /// Type of service / differentiated services field.
    ///
    /// Examples:
    /// - `0x00` = default
    /// - `0x10` = low delay
    pub tos: u8,
    /// Total length of the IP packet (header + payload) in bytes.
    ///
    /// Example: `60` for a 60-byte packet.
    pub total_len: u16,
    /// Identification field used for fragmentation and reassembly.
    ///
    /// Example: `1234`
    pub id: u16,
    /// Flags (3 bits) and fragment offset (13 bits) packed into one word.
    ///
    /// Example: `0x4000` means "Don't Fragment" flag set with offset 0.
    pub flags_frag: u16,
    /// Time to live, decremented by each router hop.
    ///
    /// Example: `64`
    pub ttl: u8,
    /// Transport layer protocol.
    ///
    /// Examples:
    /// - `6` = TCP
    /// - `17` = UDP
    /// - `1` = ICMP
    pub proto: u8,
    /// Header checksum.
    ///
    /// Example: `0xabcd`
    pub checksum: u16,
    /// Source IPv4 address.
    ///
    /// Example: `[192, 168, 1, 10]`
    pub src: [u8; 4],
    /// Destination IPv4 address.
    ///
    /// Example: `[142, 250, 80, 46]`
    pub dst: [u8; 4],
}

/// TCP header (minimum 20 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TcpHdr {
    /// Source port number.
    ///
    /// Example: `54321`
    pub sport: u16,
    /// Destination port number.
    ///
    /// Example: `443`
    pub dport: u16,
    /// Sequence number.
    ///
    /// Example: `1234567890`
    pub seq: u32,
    /// Acknowledgment number.
    ///
    /// Example: `987654321`
    pub ack_seq: u32,
    /// Data offset (4 bits), reserved (6 bits), and TCP flags (6 bits) packed into one word.
    ///
    /// Example: `0x8018` means data offset 8 (32 bytes) and flags PSH + ACK.
    pub offset_flags: u16,
    /// Receive window size in bytes.
    ///
    /// Example: `65535`
    pub window: u16,
    /// TCP checksum.
    ///
    /// Example: `0xef01`
    pub check: u16,
    /// Urgent pointer. Valid only when the URG flag is set.
    ///
    /// Example: `0`
    pub urg_ptr: u16,
}

pub fn eth_hdr(ctx: &XdpContext) -> Option<&'static EthHdr> {
    let data = ctx.data();
    let data_end = ctx.data_end();
    if data + size_of::<EthHdr>() > data_end {
        return None;
    }
    let eth = unsafe { &*(data as *const EthHdr) };
    if u16::from_be(eth.ether_type) != ETH_P_IP {
        return None;
    }
    Some(eth)
}

pub fn ipv4_hdr(ctx: &XdpContext, _eth: &EthHdr) -> Option<&'static Ip4Hdr> {
    let data = ctx.data();
    let data_end = ctx.data_end();
    let ip_data = data + size_of::<EthHdr>();
    if ip_data + size_of::<Ip4Hdr>() > data_end {
        return None;
    }
    let ip = unsafe { &*(ip_data as *const Ip4Hdr) };
    if ip.proto != IPPROTO_TCP {
        return None;
    }
    Some(ip)
}

pub fn tcp_hdr(ctx: &XdpContext, ip: &Ip4Hdr) -> Option<&'static TcpHdr> {
    let data = ctx.data();
    let data_end = ctx.data_end();
    let ihl = ((ip.ver_ihl & 0x0f) as usize) * 4;
    let tcp_data = data + size_of::<EthHdr>() + ihl;
    if tcp_data + size_of::<TcpHdr>() > data_end {
        return None;
    }
    Some(unsafe { &*(tcp_data as *const TcpHdr) })
}

/// Returns the current kernel monotonic time in milliseconds.
///
/// This is relative to system boot time, not wall-clock time.
pub fn now_ms() -> u64 {
    // bpf_ktime_get_ns returns nanoseconds since system boot.
    unsafe { bpf_ktime_get_ns() / 1_000_000 }
}

/// Hashes a TCP/IPv4 flow (source IP, destination IP, destination port) into a valid
/// array index.
///
/// The returned index is guaranteed to be in the range `[0, max_entries)`.
pub fn hash_flow(src_ip: [u8; 4], dst_ip: [u8; 4], dst_port: u16, max_entries: u32) -> u32 {
    // FNV-1a 32-bit hash constants.
    const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;
    const FNV_PRIME: u32 = 0x0100_0193;

    let mut hash = FNV_OFFSET_BASIS;

    for byte in src_ip {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
    }

    for byte in dst_ip {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
    }

    hash ^= (dst_port as u32) & 0xff;
    hash = hash.wrapping_mul(FNV_PRIME);
    hash ^= ((dst_port as u32) >> 8) & 0xff;
    hash = hash.wrapping_mul(FNV_PRIME);

    hash % max_entries
}
