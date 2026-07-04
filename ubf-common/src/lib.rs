#![no_std]

#[cfg(feature = "user")]
use aya::Pod;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UpdatableBloomFilter {
    pub counter: u8,
    pub timestamp: u64,
}

#[cfg(feature = "user")]
unsafe impl Pod for UpdatableBloomFilter {}
