//! Monitor EDID interposition and deterministic serial spoofing over both
//! `DisplayPort` I2C-over-AUX (`0x00d930`) and HDMI `NV_PMGR` hardware I2C
//! (`0x00d004`).
//!
//! Both register blocks live inside the single 4 KiB BAR0 page `0x00d000`.
//! Whenever a 128-byte VESA E-EDID base block is read from I2C slave address
//! `0x50` in segment 0, the 32-bit numeric serial (`0x0c..0x10`) and any ASCII
//! serial monitor descriptor (tag `0xff`, `desc[5..18]`) are rewritten
//! deterministically from [`spoof::Seed`], and byte `0x7f` (the 8-bit modular
//! checksum) is adjusted by the exact accumulated byte delta so the block
//! remains valid without issuing any extra bus transactions.

use spoof::Seed;

use crate::regs::{
    DP_AUX_ADDR, DP_AUX_BASE_OFFSET, DP_AUX_CHANNELS, DP_AUX_CTL, DP_AUX_READ_W0, DP_AUX_STAT,
    DP_AUX_STRIDE, DP_AUX_WRITE_W0, I2C_ADDR, I2C_BASE_OFFSET, I2C_CNTL, I2C_DATA, I2C_OVERRIDE,
    I2C_PORTS, I2C_STRIDE,
};

/// VESA E-EDID 1.4 8-byte base-block header signature.
const EDID_HEADER: [u8; 8] = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];

/// Standard DDC/EDID 7-bit I2C slave address.
const I2C_ADDR_EDID: u32 = 0x50;

/// E-DDC segment pointer 7-bit I2C slave address.
const I2C_ADDR_SEGMENT: u32 = 0x30;

/// `AUXCTL` bit 16: starts a DP-AUX transaction.
const AUXCTL_TRANSACTREQ: u32 = 1 << 16;

/// `AUXCTL` bit 8: address-only transaction (zero payload bytes).
const AUXCTL_ADDR_ONLY: u32 = 1 << 8;

/// `AUXSTAT` reply-type mask (bits 19:16; `0` = ACK).
const AUXSTAT_REPLY_TYPE_MASK: u32 = 0x000f_0000;

/// `AUXSTAT` error mask (bits 11:8; non-zero = timeout or bus error).
const AUXSTAT_ERROR_MASK: u32 = 0x0000_0f00;

/// `AUXSTAT` reply length mask (bits 4:0).
const AUXSTAT_REPLY_LEN_MASK: u32 = 0x0000_001f;

/// `I2C_CNTL` bit 0: generate I2C START.
const I2C_CNTL_GEN_START: u32 = 1 << 0;

/// `I2C_CNTL` bit 1: generate I2C STOP.
const I2C_CNTL_GEN_STOP: u32 = 1 << 1;

/// `I2C_CNTL` command field mask (bits 3:2).
const I2C_CNTL_CMD_MASK: u32 = 3 << 2;

/// `I2C_CNTL` command: read burst.
const I2C_CNTL_CMD_READ: u32 = 1 << 2;

/// `I2C_CNTL` command: write burst.
const I2C_CNTL_CMD_WRITE: u32 = 2 << 2;

/// `I2C_CNTL` burst size shift (bits 8:6, values 1..=4).
const I2C_CNTL_BURST_SHIFT: u32 = 6;

/// `I2C_CNTL` status mask (bits 30:29).
const I2C_CNTL_STATUS_MASK: u32 = 3 << 29;

/// `I2C_CNTL` status: OKAY (`0 << 29`).
const I2C_CNTL_STATUS_OKAY: u32 = 0 << 29;

/// `I2C_CNTL` status: `BUS_BUSY` (`3 << 29`).
const I2C_CNTL_STATUS_BUSY: u32 = 3 << 29;

/// `I2C_OVERRIDE` bit 0: drive SCL (`1` = release high, `0` = pull low).
const I2C_OVR_DRIVE_SCL: u32 = 1 << 0;

/// `I2C_OVERRIDE` bit 1: drive SDA (`1` = release high, `0` = pull low).
const I2C_OVR_DRIVE_SDA: u32 = 1 << 1;

/// `I2C_OVERRIDE` bit 2: bit-bang override enable.
const I2C_OVR_ENABLE: u32 = 1 << 2;

/// `I2C_OVERRIDE` bit 4: sensed SCL line state.
const I2C_OVR_SENSE_SCL: u32 = 1 << 4;

/// `I2C_OVERRIDE` bit 5: sensed SDA line state.
const I2C_OVR_SENSE_SDA: u32 = 1 << 5;

/// Shared streaming 128-byte EDID base-block transformer used by both DP-AUX
/// and HDMI hardware I2C paths.
struct EdidStream {
    /// True once bytes `0..8` matched [`EDID_HEADER`].
    valid_base_header: bool,
    /// Raw bytes captured from the current base EDID block (`0..128`).
    raw_block: [u8; 128],
    /// Running modular sum of `(spoofed_byte - raw_byte)` for bytes `0..127`.
    checksum_delta: u8,
    /// Number of complete base blocks spoofed on this bus.
    completed: u32,
}

impl EdidStream {
    const fn new() -> Self {
        Self {
            valid_base_header: false,
            raw_block: [0; 128],
            checksum_delta: 0,
            completed: 0,
        }
    }

    fn reset(&mut self) {
        self.valid_base_header = false;
        self.checksum_delta = 0;
        self.raw_block = [0; 128];
    }

    /// Processes one raw byte at base-block position `pos` (`0..128`),
    /// returning the replacement byte and `Some(completed_count)` when byte
    /// `127` finishes.
    fn feed_byte(&mut self, bus_tag: u8, pos: usize, orig: u8, seed: &Seed) -> (u8, Option<u32>) {
        self.raw_block[pos] = orig;

        if pos == 7 {
            self.valid_base_header = self.raw_block[..8] == EDID_HEADER;
        }
        if !self.valid_base_header {
            return (orig, None);
        }

        if pos == 127 {
            let fixed = orig.wrapping_sub(self.checksum_delta);
            self.completed = self.completed.saturating_add(1);
            return (fixed, Some(self.completed));
        }

        let replaced = self.transform_byte(bus_tag, pos, orig, seed);
        self.checksum_delta = self
            .checksum_delta
            .wrapping_add(replaced.wrapping_sub(orig));
        (replaced, None)
    }

    fn transform_byte(&self, bus_tag: u8, pos: usize, orig: u8, seed: &Seed) -> u8 {
        if (12..16).contains(&pos) {
            let mut key = [0u8; 8];
            key[0] = b'E';
            key[1] = bus_tag;
            #[expect(clippy::cast_possible_truncation, reason = "pos is in 12..16")]
            {
                key[2] = pos as u8;
            }
            key[3] = orig;
            key[4..8].copy_from_slice(&self.raw_block[8..12]);
            return spoof::bytes(&key, seed)[0];
        }

        if let Some(desc_text_offset) = ascii_serial_text_offset(&self.raw_block, pos)
            && orig.is_ascii_alphanumeric()
        {
            let mut pair = [orig, 0];
            spoof::serial_fragment(&mut pair, desc_text_offset * 2, seed);
            return pair[0];
        }

        orig
    }
}

/// Returns `Some(0..13)` if `pos` falls inside the 13-byte text payload of an
/// EDID ASCII serial descriptor (tag `0xff`).
fn ascii_serial_text_offset(raw_block: &[u8; 128], pos: usize) -> Option<usize> {
    if !(54..126).contains(&pos) {
        return None;
    }
    let desc_idx = (pos - 54) / 18;
    let desc_base = 54 + desc_idx * 18;
    let within = pos - desc_base;
    if within < 5 {
        return None;
    }
    let is_ascii_serial = raw_block[desc_base] == 0
        && raw_block[desc_base + 1] == 0
        && raw_block[desc_base + 2] == 0
        && raw_block[desc_base + 3] == 0xff
        && raw_block[desc_base + 4] == 0;
    if is_ascii_serial {
        Some(within - 5)
    } else {
        None
    }
}

/// Decoded DP-AUX register within a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuxReg {
    WriteData(usize),
    ReadData(usize),
    Addr,
    Ctl,
    Stat,
}

/// Decoded HDMI hardware I2C register within a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum I2cReg {
    Cntl,
    Addr,
    Data,
    Override,
}

const fn decode_aux(offset: u64) -> Option<(usize, AuxReg)> {
    if offset < DP_AUX_BASE_OFFSET {
        return None;
    }
    let rel = offset - DP_AUX_BASE_OFFSET;
    let channel = (rel / DP_AUX_STRIDE) as usize;
    if channel >= DP_AUX_CHANNELS {
        return None;
    }
    let reg = rel % DP_AUX_STRIDE;
    let decoded = match reg {
        r if r < DP_AUX_WRITE_W0 + 16 && r.is_multiple_of(4) => {
            AuxReg::WriteData(((r - DP_AUX_WRITE_W0) / 4) as usize)
        }
        r if r >= DP_AUX_READ_W0
            && r < DP_AUX_READ_W0 + 16
            && (r - DP_AUX_READ_W0).is_multiple_of(4) =>
        {
            AuxReg::ReadData(((r - DP_AUX_READ_W0) / 4) as usize)
        }
        DP_AUX_ADDR => AuxReg::Addr,
        DP_AUX_CTL => AuxReg::Ctl,
        DP_AUX_STAT => AuxReg::Stat,
        _ => return None,
    };
    Some((channel, decoded))
}

const fn decode_i2c(offset: u64) -> Option<(usize, I2cReg)> {
    if offset < I2C_BASE_OFFSET {
        return None;
    }
    let rel = offset - I2C_BASE_OFFSET;
    let port = (rel / I2C_STRIDE) as usize;
    if port >= I2C_PORTS {
        return None;
    }
    let reg = rel % I2C_STRIDE;
    let decoded = match reg {
        I2C_CNTL => I2cReg::Cntl,
        I2C_ADDR => I2cReg::Addr,
        I2C_DATA => I2cReg::Data,
        I2C_OVERRIDE => I2cReg::Override,
        _ => return None,
    };
    Some((port, decoded))
}

/// Pending DP-AUX I2C-over-AUX read transaction to the EDID slave address.
#[derive(Clone, Copy, Debug)]
struct ActiveAuxRead {
    start_offset: u8,
    requested_len: u8,
    reply_len: u8,
    acked: bool,
    cached_words: [Option<u32>; 4],
}

/// Per-channel DP-AUX EDID tracking state.
struct AuxChannel {
    addr: u32,
    write_buf: [u8; 16],
    segment: u8,
    offset: u8,
    stream: EdidStream,
    active_read: Option<ActiveAuxRead>,
}

impl AuxChannel {
    const fn new() -> Self {
        Self {
            addr: 0,
            write_buf: [0; 16],
            segment: 0,
            offset: 0,
            stream: EdidStream::new(),
            active_read: None,
        }
    }

    fn on_write(&mut self, reg: AuxReg, value: u32) {
        match reg {
            AuxReg::WriteData(word) => {
                let start = word * 4;
                self.write_buf[start..start + 4].copy_from_slice(&value.to_le_bytes());
            }
            AuxReg::Addr => self.addr = value & 0x000f_ffff,
            AuxReg::Ctl => self.on_ctl_write(value),
            AuxReg::ReadData(_) | AuxReg::Stat => {}
        }
    }

    fn on_ctl_write(&mut self, value: u32) {
        if (value & AUXCTL_TRANSACTREQ) == 0 {
            return;
        }
        if let Some(prev) = self.active_read.take()
            && prev.acked
        {
            self.offset = prev.start_offset.wrapping_add(prev.reply_len);
        }

        let cmd = (value >> 12) & 0x0f;
        let is_i2c = (cmd & 0x08) == 0;
        let is_read = (cmd & 0x01) != 0;
        let addr_only = (value & AUXCTL_ADDR_ONLY) != 0;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "masked to 0..=15 before adding 1, always in 1..=16"
        )]
        let len = ((value & 0x0f) + 1) as u8;

        if !is_i2c {
            return;
        }

        if !is_read {
            if !addr_only {
                if self.addr == I2C_ADDR_SEGMENT {
                    self.segment = self.write_buf[0];
                } else if self.addr == I2C_ADDR_EDID {
                    self.offset = self.write_buf[0];
                    if self.segment == 0 && self.offset == 0 {
                        self.stream.reset();
                    }
                }
            } else if self.addr == I2C_ADDR_EDID && (cmd & 0x04) == 0 {
                self.segment = 0;
            }
            return;
        }

        if !addr_only && self.addr == I2C_ADDR_EDID && self.segment == 0 && self.offset < 128 {
            if self.offset == 0 {
                self.stream.reset();
            }
            self.active_read = Some(ActiveAuxRead {
                start_offset: self.offset,
                requested_len: len,
                reply_len: 0,
                acked: false,
                cached_words: [None; 4],
            });
        }
    }

    fn on_stat_read(&mut self, stat: u32) {
        let Some(active) = self.active_read.as_mut() else {
            return;
        };
        if (stat & AUXSTAT_REPLY_TYPE_MASK) != 0 || (stat & AUXSTAT_ERROR_MASK) != 0 {
            self.active_read = None;
            return;
        }
        let hw_len = (stat & AUXSTAT_REPLY_LEN_MASK) as u8;
        active.reply_len = if hw_len == 0 {
            active.requested_len
        } else {
            hw_len.min(active.requested_len)
        };
        active.acked = true;
    }

    fn on_data_read(
        &mut self,
        channel_idx: usize,
        word: usize,
        raw_word: u32,
        seed: &Seed,
    ) -> (u32, Option<u32>) {
        let Some(active) = self.active_read else {
            return (raw_word, None);
        };
        if let Some(cached) = active.cached_words[word] {
            return (cached, None);
        }

        let effective_len = if active.acked {
            active.reply_len
        } else {
            active.requested_len
        };
        let byte_start = usize::from(active.start_offset) + word * 4;
        let chunk_end = (usize::from(active.start_offset) + usize::from(effective_len)).min(128);
        if byte_start >= chunk_end {
            return (raw_word, None);
        }

        #[expect(clippy::cast_possible_truncation, reason = "channel_idx < 8")]
        let bus_tag = channel_idx as u8;
        let mut bytes = raw_word.to_le_bytes();
        let mut finished_base = None;

        for (i, byte) in bytes.iter_mut().enumerate() {
            let pos = byte_start + i;
            if pos >= chunk_end {
                break;
            }
            let (replaced, done) = self.stream.feed_byte(bus_tag, pos, *byte, seed);
            *byte = replaced;
            if done.is_some() {
                finished_base = done;
            }
        }

        let result = u32::from_le_bytes(bytes);
        if let Some(active_mut) = self.active_read.as_mut() {
            active_mut.cached_words[word] = Some(result);
            active_mut.acked = true;
            active_mut.reply_len = effective_len;
        }
        (result, finished_base)
    }
}

/// Pending HDMI hardware I2C burst read (`1..=4` bytes).
#[derive(Clone, Copy, Debug)]
struct ActiveI2cRead {
    start_offset: u8,
    len: u8,
    cached: Option<u32>,
}

/// Phase of a bit-banged I2C transaction over `I2C_OVERRIDE`.
#[derive(Clone, Copy, Debug)]
enum BbPhase {
    Idle,
    Address {
        shift: u8,
        bits: u8,
    },
    WriteData {
        slave: u8,
        shift: u8,
        bits: u8,
    },
    ReadEdid {
        bit_idx: u8,
        cur_raw: u8,
        cur_spoof: Option<u8>,
        sampled: bool,
        active: bool,
    },
}

/// Bit-banged I2C EDID state for one `NV_PMGR` port (`I2C_OVERRIDE`).
struct BitBangI2c {
    prev_scl: bool,
    prev_sda: bool,
    phase: BbPhase,
    segment: u8,
    offset: u8,
    spoofed_sum: u8,
    stream: EdidStream,
}

impl BitBangI2c {
    const fn new() -> Self {
        Self {
            prev_scl: true,
            prev_sda: true,
            phase: BbPhase::Idle,
            segment: 0,
            offset: 0,
            spoofed_sum: 0,
            stream: EdidStream::new(),
        }
    }

    fn prepare_spoof_byte(&self, port_idx: usize, pos: usize, seed: &Seed) -> Option<u8> {
        if !self.stream.valid_base_header {
            return None;
        }
        #[expect(clippy::cast_possible_truncation, reason = "port_idx < 10")]
        let port_u8 = port_idx as u8;
        if (12..16).contains(&pos) {
            let mut key = [0u8; 8];
            key[0] = b'B';
            key[1] = port_u8;
            #[expect(clippy::cast_possible_truncation, reason = "pos is in 12..16")]
            {
                key[2] = pos as u8;
            }
            key[4..8].copy_from_slice(&self.stream.raw_block[8..12]);
            return Some(spoof::bytes(&key, seed)[0]);
        }
        if let Some(text_idx) = ascii_serial_text_offset(&self.stream.raw_block, pos) {
            if text_idx == 12 {
                return Some(0x0a);
            }
            let mut key = [0u8; 8];
            key[0] = b'A';
            key[1] = port_u8;
            #[expect(clippy::cast_possible_truncation, reason = "text_idx < 12")]
            {
                key[2] = text_idx as u8;
            }
            key[4..8].copy_from_slice(&self.stream.raw_block[8..12]);
            let v = spoof::bytes(&key, seed)[0] % 36;
            let ch = if v < 10 { b'0' + v } else { b'A' + (v - 10) };
            return Some(ch);
        }
        if pos == 127 {
            return Some(0u8.wrapping_sub(self.spoofed_sum));
        }
        None
    }

    fn on_write(&mut self, port_idx: usize, value: u32, seed: &Seed) -> Option<u32> {
        if (value & I2C_OVR_ENABLE) == 0 {
            self.phase = BbPhase::Idle;
            self.prev_scl = true;
            self.prev_sda = true;
            return None;
        }
        let scl = (value & I2C_OVR_DRIVE_SCL) != 0;
        let sda = (value & I2C_OVR_DRIVE_SDA) != 0;
        let mut finished = None;

        if self.prev_scl && scl && self.prev_sda && !sda {
            self.phase = BbPhase::Address { shift: 0, bits: 0 };
        } else if self.prev_scl && scl && !self.prev_sda && sda {
            self.phase = BbPhase::Idle;
            self.segment = 0;
        } else if !self.prev_scl && scl {
            self.on_scl_rising(port_idx, sda, seed);
        } else if self.prev_scl && !scl {
            finished = self.on_scl_falling();
        }

        self.prev_scl = scl;
        self.prev_sda = sda;
        finished
    }

    fn on_scl_rising(&mut self, port_idx: usize, sda: bool, seed: &Seed) {
        match self.phase {
            BbPhase::Idle => {}
            BbPhase::Address { shift, bits } if bits < 8 => {
                self.phase = BbPhase::Address {
                    shift: (shift << 1) | u8::from(sda),
                    bits: bits + 1,
                };
            }
            BbPhase::Address { shift, .. } => {
                let slave = shift >> 1;
                let is_read = (shift & 1) != 0;
                if !is_read {
                    self.phase = BbPhase::WriteData {
                        slave,
                        shift: 0,
                        bits: 0,
                    };
                } else if u32::from(slave) == I2C_ADDR_EDID
                    && self.segment == 0
                    && self.offset < 128
                {
                    if self.offset == 0 {
                        self.stream.reset();
                        self.spoofed_sum = 0;
                    }
                    let cur_spoof =
                        self.prepare_spoof_byte(port_idx, usize::from(self.offset), seed);
                    self.phase = BbPhase::ReadEdid {
                        bit_idx: 0,
                        cur_raw: 0,
                        cur_spoof,
                        sampled: false,
                        active: false,
                    };
                } else {
                    self.phase = BbPhase::Idle;
                }
            }
            BbPhase::WriteData { slave, shift, bits } if bits < 8 => {
                self.phase = BbPhase::WriteData {
                    slave,
                    shift: (shift << 1) | u8::from(sda),
                    bits: bits + 1,
                };
            }
            BbPhase::WriteData { slave, shift, .. } => {
                if u32::from(slave) == I2C_ADDR_SEGMENT {
                    self.segment = shift;
                } else if u32::from(slave) == I2C_ADDR_EDID {
                    self.offset = shift;
                    if self.segment == 0 && self.offset == 0 {
                        self.stream.reset();
                        self.spoofed_sum = 0;
                    }
                }
                self.phase = BbPhase::WriteData {
                    slave,
                    shift: 0,
                    bits: 0,
                };
            }
            BbPhase::ReadEdid {
                bit_idx,
                cur_raw,
                cur_spoof,
                ..
            } if bit_idx < 8 => {
                self.phase = BbPhase::ReadEdid {
                    bit_idx,
                    cur_raw,
                    cur_spoof,
                    sampled: false,
                    active: true,
                };
            }
            BbPhase::ReadEdid { .. } if sda => {
                self.phase = BbPhase::Idle;
            }
            BbPhase::ReadEdid { .. } => {
                self.offset = self.offset.wrapping_add(1);
                if self.offset < 128 {
                    let next_spoof =
                        self.prepare_spoof_byte(port_idx, usize::from(self.offset), seed);
                    self.phase = BbPhase::ReadEdid {
                        bit_idx: 0,
                        cur_raw: 0,
                        cur_spoof: next_spoof,
                        sampled: false,
                        active: false,
                    };
                } else {
                    self.phase = BbPhase::Idle;
                }
            }
        }
    }

    fn on_scl_falling(&mut self) -> Option<u32> {
        let BbPhase::ReadEdid {
            bit_idx,
            cur_raw,
            cur_spoof,
            sampled,
            active,
        } = self.phase
        else {
            return None;
        };
        if !active || bit_idx >= 8 {
            return None;
        }
        let next_bit = bit_idx + 1;
        let mut finished = None;
        if next_bit == 8 {
            let pos = usize::from(self.offset);
            self.stream.raw_block[pos] = cur_raw;
            if pos == 7 {
                self.stream.valid_base_header = self.stream.raw_block[..8] == EDID_HEADER;
            }
            let out_byte = cur_spoof.unwrap_or(cur_raw);
            if pos < 127 {
                self.spoofed_sum = self.spoofed_sum.wrapping_add(out_byte);
            } else if pos == 127 && self.stream.valid_base_header {
                self.stream.completed = self.stream.completed.saturating_add(1);
                finished = Some(self.stream.completed);
            }
        }
        self.phase = BbPhase::ReadEdid {
            bit_idx: next_bit,
            cur_raw,
            cur_spoof,
            sampled,
            active: false,
        };
        finished
    }

    fn on_read(&mut self, raw_value: u32) -> u32 {
        let BbPhase::ReadEdid {
            bit_idx,
            cur_raw,
            cur_spoof,
            sampled,
            active,
        } = &mut self.phase
        else {
            return raw_value;
        };
        if !*active || *bit_idx >= 8 || !self.prev_scl {
            return raw_value;
        }
        if !*sampled && (raw_value & I2C_OVR_SENSE_SCL) != 0 {
            let real_sda = (raw_value & I2C_OVR_SENSE_SDA) != 0;
            *cur_raw = (*cur_raw << 1) | u8::from(real_sda);
            *sampled = true;
        }
        if let Some(sp) = *cur_spoof {
            let bit = ((sp >> (7 - *bit_idx)) & 1) != 0;
            if bit {
                raw_value | I2C_OVR_SENSE_SDA
            } else {
                raw_value & !I2C_OVR_SENSE_SDA
            }
        } else {
            raw_value
        }
    }
}

/// Per-port `NV_PMGR` HDMI I2C EDID tracking state (both HW I2C and bit-bang).
struct I2cPort {
    addr_reg: u32,
    write_data: u32,
    awaiting_slave_byte: bool,
    current_slave: Option<u8>,
    segment: u8,
    offset: u8,
    stream: EdidStream,
    active_read: Option<ActiveI2cRead>,
    bitbang: BitBangI2c,
}

impl I2cPort {
    const fn new() -> Self {
        Self {
            addr_reg: 0,
            write_data: 0,
            awaiting_slave_byte: false,
            current_slave: None,
            segment: 0,
            offset: 0,
            stream: EdidStream::new(),
            active_read: None,
            bitbang: BitBangI2c::new(),
        }
    }

    fn is_edid_addr(&self) -> bool {
        let low7 = self.addr_reg & 0x7f;
        let shifted7 = (self.addr_reg >> 1) & 0x7f;
        low7 == I2C_ADDR_EDID || shifted7 == I2C_ADDR_EDID || self.current_slave == Some(0x50)
    }

    fn on_write(&mut self, port_idx: usize, reg: I2cReg, value: u32, seed: &Seed) -> Option<u32> {
        match reg {
            I2cReg::Addr => {
                self.addr_reg = value;
                None
            }
            I2cReg::Data => {
                self.write_data = value;
                None
            }
            I2cReg::Cntl => {
                self.on_cntl_write(value);
                None
            }
            I2cReg::Override => self.bitbang.on_write(port_idx, value, seed),
        }
    }

    fn on_cntl_write(&mut self, value: u32) {
        let cmd = value & I2C_CNTL_CMD_MASK;
        let has_start = (value & I2C_CNTL_GEN_START) != 0;
        let has_stop = (value & I2C_CNTL_GEN_STOP) != 0;
        let burst = (((value >> I2C_CNTL_BURST_SHIFT) & 0x07).clamp(1, 4)) as u8;

        if has_start && cmd != I2C_CNTL_CMD_READ {
            self.awaiting_slave_byte = true;
            self.current_slave = None;
        }

        if cmd == I2C_CNTL_CMD_WRITE {
            let mut idx = 0u8;
            while idx < burst {
                let shift = u32::from(burst - 1 - idx) * 8;
                let byte = ((self.write_data >> shift) & 0xff) as u8;
                if self.awaiting_slave_byte {
                    self.awaiting_slave_byte = false;
                    self.current_slave = Some(byte >> 1);
                } else {
                    let slave = self.current_slave.unwrap_or((self.addr_reg & 0x7f) as u8);
                    if u32::from(slave) == I2C_ADDR_SEGMENT {
                        self.segment = byte;
                    } else if u32::from(slave) == I2C_ADDR_EDID {
                        self.offset = byte;
                        if self.segment == 0 && self.offset == 0 {
                            self.stream.reset();
                        }
                    }
                }
                idx += 1;
            }
        } else if cmd == I2C_CNTL_CMD_READ {
            if self.is_edid_addr() && self.segment == 0 && self.offset < 128 {
                if self.offset == 0 {
                    self.stream.reset();
                }
                self.active_read = Some(ActiveI2cRead {
                    start_offset: self.offset,
                    len: burst,
                    cached: None,
                });
            } else {
                self.active_read = None;
            }
        }

        if has_stop && cmd != I2C_CNTL_CMD_READ {
            self.awaiting_slave_byte = false;
            self.current_slave = None;
            self.segment = 0;
        }
    }

    fn on_cntl_read(&mut self, value: u32) {
        let status = value & I2C_CNTL_STATUS_MASK;
        if status != I2C_CNTL_STATUS_OKAY && status != I2C_CNTL_STATUS_BUSY {
            self.active_read = None;
        }
    }

    fn on_data_read(&mut self, port_idx: usize, raw_value: u32, seed: &Seed) -> (u32, Option<u32>) {
        let Some(mut active) = self.active_read else {
            return (raw_value, None);
        };
        if let Some(cached) = active.cached {
            return (cached, None);
        }

        let len = active.len.min(4);
        #[expect(clippy::cast_possible_truncation, reason = "port_idx < 10")]
        let bus_tag = 0x80 | (port_idx as u8);
        let mut out_val = raw_value;
        let mut finished = None;

        for i in 0..len {
            let pos = usize::from(active.start_offset) + usize::from(i);
            if pos >= 128 {
                break;
            }
            let shift = u32::from(len - 1 - i) * 8;
            let orig = ((raw_value >> shift) & 0xff) as u8;
            let (replaced, done) = self.stream.feed_byte(bus_tag, pos, orig, seed);
            out_val = (out_val & !(0xffu32 << shift)) | (u32::from(replaced) << shift);
            if done.is_some() {
                finished = done;
            }
        }

        active.cached = Some(out_val);
        self.active_read = Some(active);
        self.offset = active.start_offset.wrapping_add(len);
        (out_val, finished)
    }
}

/// Which transport completed an EDID base-block spoof, for diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EdidEvent {
    /// Completed a 128-byte base EDID spoof on DP-AUX `channel`.
    DpAux { channel: usize, count: u32 },
    /// Completed a 128-byte base EDID spoof on HDMI hardware I2C `port`.
    HdmiI2c { port: usize, count: u32 },
    /// Completed a 128-byte base EDID spoof on HDMI bit-bang `I2C_OVERRIDE`
    /// `port`.
    HdmiBitBang { port: usize, count: u32 },
}

/// Monitor EDID interposition state across all DP-AUX channels and HDMI I2C
/// ports inside `PMGR_AUX_PAGE` (`0x00d000`).
pub(crate) struct EdidState {
    aux: [AuxChannel; DP_AUX_CHANNELS],
    i2c: [I2cPort; I2C_PORTS],
}

impl EdidState {
    /// Creates an idle initial state for all DP-AUX channels and I2C ports.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            aux: [const { AuxChannel::new() }; DP_AUX_CHANNELS],
            i2c: [const { I2cPort::new() }; I2C_PORTS],
        }
    }

    /// Processes a 32-bit write to `PMGR_AUX_PAGE` at `offset`.
    pub(crate) fn on_write(&mut self, offset: u64, value: u32, seed: &Seed) -> Option<EdidEvent> {
        if let Some((ch, reg)) = decode_aux(offset) {
            self.aux[ch].on_write(reg, value);
            return None;
        }
        if let Some((port, reg)) = decode_i2c(offset)
            && let Some(count) = self.i2c[port].on_write(port, reg, value, seed)
        {
            return Some(EdidEvent::HdmiBitBang { port, count });
        }
        None
    }

    /// Processes a 32-bit read from `PMGR_AUX_PAGE` at `offset`, returning the
    /// (possibly spoofed) register value and an optional completion event.
    pub(crate) fn on_read(
        &mut self,
        offset: u64,
        raw_value: u32,
        seed: &Seed,
    ) -> (u32, Option<EdidEvent>) {
        if let Some((ch, reg)) = decode_aux(offset) {
            return match reg {
                AuxReg::Stat => {
                    self.aux[ch].on_stat_read(raw_value);
                    (raw_value, None)
                }
                AuxReg::ReadData(word) => {
                    let (val, done) = self.aux[ch].on_data_read(ch, word, raw_value, seed);
                    (
                        val,
                        done.map(|count| EdidEvent::DpAux { channel: ch, count }),
                    )
                }
                AuxReg::WriteData(_) | AuxReg::Addr | AuxReg::Ctl => (raw_value, None),
            };
        }
        if let Some((port, reg)) = decode_i2c(offset) {
            return match reg {
                I2cReg::Cntl => {
                    self.i2c[port].on_cntl_read(raw_value);
                    (raw_value, None)
                }
                I2cReg::Data => {
                    let (val, done) = self.i2c[port].on_data_read(port, raw_value, seed);
                    (val, done.map(|count| EdidEvent::HdmiI2c { port, count }))
                }
                I2cReg::Override => (self.i2c[port].bitbang.on_read(raw_value), None),
                I2cReg::Addr => (raw_value, None),
            };
        }
        (raw_value, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_edid(numeric_serial: u32, ascii_serial: Option<&[u8]>) -> [u8; 128] {
        let mut edid = [0u8; 128];
        edid[..8].copy_from_slice(&EDID_HEADER);
        edid[8..10].copy_from_slice(&0x2163u16.to_be_bytes());
        edid[10..12].copy_from_slice(&0x2520u16.to_le_bytes());
        edid[12..16].copy_from_slice(&numeric_serial.to_le_bytes());
        edid[16] = 10;
        edid[17] = 33;

        if let Some(serial) = ascii_serial {
            edid[54 + 3] = 0xff;
            let len = serial.len().min(13);
            edid[54 + 5..54 + 5 + len].copy_from_slice(&serial[..len]);
            if len < 13 {
                edid[54 + 5 + len] = 0x0a;
                for b in &mut edid[54 + 5 + len + 1..54 + 18] {
                    *b = b' ';
                }
            }
        }

        edid[108 + 3] = 0xfc;
        edid[108 + 5..108 + 12].copy_from_slice(b"TESTMON");

        let sum = edid[..127].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        edid[127] = 0u8.wrapping_sub(sum);
        edid
    }

    fn simulate_dp_aux_read(
        state: &mut EdidState,
        channel: usize,
        edid: &[u8; 128],
        chunk_size: usize,
        seed: &Seed,
    ) -> [u8; 128] {
        let base = DP_AUX_BASE_OFFSET + (channel as u64) * DP_AUX_STRIDE;

        state.on_write(base + DP_AUX_WRITE_W0, 0, seed);
        state.on_write(base + DP_AUX_ADDR, I2C_ADDR_EDID, seed);
        state.on_write(base + DP_AUX_CTL, (0x04 << 12) | AUXCTL_TRANSACTREQ, seed);

        let mut out = [0u8; 128];
        let mut off = 0usize;
        while off < 128 {
            let len = chunk_size.min(128 - off);
            let len_u32 = u32::try_from(len).unwrap();
            state.on_write(base + DP_AUX_ADDR, I2C_ADDR_EDID, seed);
            state.on_write(
                base + DP_AUX_CTL,
                (0x05 << 12) | (len_u32 - 1) | AUXCTL_TRANSACTREQ,
                seed,
            );
            let _ = state.on_read(base + DP_AUX_STAT, len_u32, seed);

            let words = len.div_ceil(4);
            for w in 0..words {
                let mut raw_bytes = [0u8; 4];
                for (i, slot) in raw_bytes.iter_mut().enumerate() {
                    let p = off + w * 4 + i;
                    if p < off + len {
                        *slot = edid[p];
                    }
                }
                let raw_word = u32::from_le_bytes(raw_bytes);
                let (spoofed_word, _) =
                    state.on_read(base + DP_AUX_READ_W0 + (w as u64) * 4, raw_word, seed);
                let spoofed_bytes = spoofed_word.to_le_bytes();
                for (i, &byte) in spoofed_bytes.iter().enumerate() {
                    let p = off + w * 4 + i;
                    if p < off + len {
                        out[p] = byte;
                    }
                }
            }
            off += len;
        }
        out
    }

    fn simulate_hdmi_i2c_read(
        state: &mut EdidState,
        port: usize,
        edid: &[u8; 128],
        burst: usize,
        seed: &Seed,
    ) -> [u8; 128] {
        let base = I2C_BASE_OFFSET + (port as u64) * I2C_STRIDE;

        state.on_write(base + I2C_CNTL, I2C_CNTL_GEN_START, seed);
        state.on_write(base + I2C_DATA, 0xa0, seed);
        state.on_write(
            base + I2C_CNTL,
            I2C_CNTL_CMD_WRITE | (1 << I2C_CNTL_BURST_SHIFT),
            seed,
        );
        state.on_write(base + I2C_DATA, 0x00, seed);
        state.on_write(
            base + I2C_CNTL,
            I2C_CNTL_CMD_WRITE | (1 << I2C_CNTL_BURST_SHIFT),
            seed,
        );

        state.on_write(base + I2C_ADDR, I2C_ADDR_EDID, seed);
        let mut out = [0u8; 128];
        let mut off = 0usize;
        while off < 128 {
            let len = burst.min(128 - off);
            let len_u32 = u32::try_from(len).unwrap();
            state.on_write(
                base + I2C_CNTL,
                I2C_CNTL_GEN_START
                    | I2C_CNTL_CMD_READ
                    | (len_u32 << I2C_CNTL_BURST_SHIFT)
                    | (1 << 31),
                seed,
            );
            let _ = state.on_read(base + I2C_CNTL, I2C_CNTL_STATUS_OKAY, seed);

            let mut raw_word = 0u32;
            for i in 0..len {
                raw_word = (raw_word << 8) | u32::from(edid[off + i]);
            }
            let (spoofed_word, _) = state.on_read(base + I2C_DATA, raw_word, seed);
            for i in 0..len {
                let shift = (len - 1 - i) * 8;
                out[off + i] = ((spoofed_word >> shift) & 0xff) as u8;
            }
            off += len;
        }
        state.on_write(base + I2C_CNTL, I2C_CNTL_GEN_STOP, seed);
        out
    }

    fn simulate_bitbang_read(
        state: &mut EdidState,
        port: usize,
        edid: &[u8; 128],
        seed: &Seed,
    ) -> ([u8; 128], bool) {
        let ovr = I2C_BASE_OFFSET + (port as u64) * I2C_STRIDE + I2C_OVERRIDE;
        let drive = |state: &mut EdidState, scl: bool, sda: bool| -> Option<EdidEvent> {
            let val = I2C_OVR_ENABLE
                | if scl { I2C_OVR_DRIVE_SCL } else { 0 }
                | if sda { I2C_OVR_DRIVE_SDA } else { 0 };
            state.on_write(ovr, val, seed)
        };
        let send_byte = |state: &mut EdidState, byte: u8| {
            for b in (0..8).rev() {
                let bit = ((byte >> b) & 1) != 0;
                drive(state, false, bit);
                drive(state, true, bit);
                drive(state, false, bit);
            }
            // 9th clock: slave ACK
            drive(state, false, true);
            drive(state, true, true);
            drive(state, false, true);
        };

        // Init idle high, START, write 0xA0 + offset 0x00
        drive(state, true, true);
        drive(state, true, false);
        drive(state, false, false);
        send_byte(state, 0xa0);
        send_byte(state, 0x00);

        // Repeated START, write 0xA1 (EDID read)
        drive(state, false, true);
        drive(state, true, true);
        drive(state, true, false);
        drive(state, false, false);
        send_byte(state, 0xa1);

        let mut out = [0u8; 128];
        let mut saw_event = false;
        for (idx, dst) in out.iter_mut().enumerate() {
            let mut byte = 0u8;
            for b in (0..8).rev() {
                drive(state, false, true);
                drive(state, true, true);
                let real_bit = ((edid[idx] >> b) & 1) != 0;
                let hw_reg = I2C_OVR_SENSE_SCL | if real_bit { I2C_OVR_SENSE_SDA } else { 0 };
                // Mirror busgf119: read once for sense_scl, then again for sense_sda.
                let _ = state.on_read(ovr, hw_reg, seed);
                let (sensed, _) = state.on_read(ovr, hw_reg, seed);
                let bit = (sensed & I2C_OVR_SENSE_SDA) != 0;
                byte = (byte << 1) | u8::from(bit);
                if matches!(
                    drive(state, false, true),
                    Some(EdidEvent::HdmiBitBang { .. })
                ) {
                    saw_event = true;
                }
            }
            *dst = byte;
            // Master ACK for bytes 0..127, NACK for byte 127
            let nack = idx == 127;
            drive(state, false, nack);
            drive(state, true, nack);
            drive(state, false, nack);
        }

        // STOP
        drive(state, false, false);
        drive(state, true, false);
        drive(state, true, true);
        (out, saw_event)
    }

    #[test]
    fn dp_aux_spoofs_numeric_and_ascii_serial_with_valid_checksum() {
        let seed_a = Seed::new([0x11; 16]);
        let seed_b = Seed::new([0x22; 16]);
        let orig = sample_edid(0x1234_5678, Some(b"0000000000001"));

        let mut state1 = EdidState::new();
        let spoofed_a1 = simulate_dp_aux_read(&mut state1, 0, &orig, 16, &seed_a);
        let spoofed_a2 = simulate_dp_aux_read(&mut state1, 0, &orig, 16, &seed_a);

        let mut state2 = EdidState::new();
        let spoofed_b = simulate_dp_aux_read(&mut state2, 0, &orig, 16, &seed_b);

        assert_eq!(spoofed_a1, spoofed_a2);
        assert_ne!(spoofed_a1, orig);
        assert_ne!(spoofed_a1, spoofed_b);
        assert_eq!(spoofed_a1.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
        assert_eq!(&spoofed_a1[8..12], &orig[8..12]);
        assert_eq!(&spoofed_a1[108..126], &orig[108..126]);
        assert_ne!(&spoofed_a1[12..16], &orig[12..16]);
        assert_ne!(&spoofed_a1[54 + 5..54 + 18], &orig[54 + 5..54 + 18]);
    }

    #[test]
    fn hdmi_i2c_spoofs_4byte_and_1byte_bursts_identically() {
        let seed = Seed::new([0x77; 16]);
        let orig = sample_edid(0, Some(b"0000000000001"));

        let mut s4 = EdidState::new();
        let out4 = simulate_hdmi_i2c_read(&mut s4, 3, &orig, 4, &seed);

        let mut s1 = EdidState::new();
        let out1 = simulate_hdmi_i2c_read(&mut s1, 3, &orig, 1, &seed);

        assert_eq!(out4, out1);
        assert_ne!(out4, orig);
        assert_ne!(&out4[12..16], &[0, 0, 0, 0]);
        assert_ne!(&out4[54 + 5..54 + 18], &orig[54 + 5..54 + 18]);
        assert_eq!(&out4[8..12], &orig[8..12]);
        assert_eq!(out4.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
    }

    #[test]
    fn hdmi_bitbang_i2c_spoofs_numeric_and_ascii_serial() {
        let seed_a = Seed::new([0x33; 16]);
        let seed_b = Seed::new([0x44; 16]);
        let orig = sample_edid(0, Some(b"0000000000001"));

        let mut st = EdidState::new();
        let (out_a1, ev1) = simulate_bitbang_read(&mut st, 1, &orig, &seed_a);
        let (out_a2, ev2) = simulate_bitbang_read(&mut st, 1, &orig, &seed_a);
        let (out_b, _) = simulate_bitbang_read(&mut st, 1, &orig, &seed_b);

        assert!(ev1 && ev2);
        assert_eq!(out_a1, out_a2);
        assert_ne!(out_a1, orig);
        assert_ne!(out_a1, out_b);
        assert_eq!(&out_a1[..8], &EDID_HEADER);
        assert_eq!(&out_a1[8..12], &orig[8..12]);
        assert_eq!(&out_a1[108..126], &orig[108..126]);
        assert_ne!(&out_a1[12..16], &[0, 0, 0, 0]);
        assert_ne!(&out_a1[54 + 5..54 + 18], &orig[54 + 5..54 + 18]);
        assert_eq!(out_a1[54 + 17], 0x0a);
        assert_eq!(
            out_a1.iter().fold(0u8, |a, &b| a.wrapping_add(b)),
            0,
            "bit-bang spoofed EDID checksum must be 0"
        );
    }

    #[test]
    fn dp_aux_chunk_sizes_agree_and_zero_serial_is_spoofed() {
        let seed = Seed::new([0x5a; 16]);
        let orig = sample_edid(0, None);

        let mut s16 = EdidState::new();
        let out16 = simulate_dp_aux_read(&mut s16, 2, &orig, 16, &seed);

        let mut s4 = EdidState::new();
        let out4 = simulate_dp_aux_read(&mut s4, 2, &orig, 4, &seed);

        assert_eq!(out16, out4);
        assert_ne!(&out16[12..16], &[0, 0, 0, 0]);
        assert_eq!(out16.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
    }

    #[test]
    fn defer_retry_does_not_corrupt_offset() {
        let seed = Seed::new([0x99; 16]);
        let orig = sample_edid(0xdead_beef, Some(b"SN-ABC123"));
        let mut state = EdidState::new();
        let base = DP_AUX_BASE_OFFSET;

        state.on_write(base + DP_AUX_WRITE_W0, 0, &seed);
        state.on_write(base + DP_AUX_ADDR, I2C_ADDR_EDID, &seed);
        state.on_write(base + DP_AUX_CTL, (0x04 << 12) | AUXCTL_TRANSACTREQ, &seed);

        state.on_write(base + DP_AUX_ADDR, I2C_ADDR_EDID, &seed);
        state.on_write(
            base + DP_AUX_CTL,
            (0x05 << 12) | 15 | AUXCTL_TRANSACTREQ,
            &seed,
        );
        let _ = state.on_read(base + DP_AUX_STAT, 0x0002_0000, &seed);

        let out = simulate_dp_aux_read(&mut state, 0, &orig, 16, &seed);
        assert_eq!(out.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
        assert_ne!(&out[12..16], &orig[12..16]);
    }
}
