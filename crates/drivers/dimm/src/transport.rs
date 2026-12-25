//! Live SPD transaction proxying with per-device pointers and per-bus pages.
//!
//! EEPROM data always comes from the physical bus. Address-only transactions
//! restore a virtual current pointer before Receive Byte; DDR4 page queries
//! resolve shared page state, and DDR3 checksum context is read back after
//! potentially relevant programming instead of treating ACK as stored data.

use alloc::vec::Vec;

use bitfield_struct::bitfield;
use thiserror::Error;

use crate::{
    proxy::{
        BLOCK_BYTES, Completion, Protocol, STATUS_BUS_ERROR, STATUS_BUSY, STATUS_DEVICE_ERROR,
        STATUS_FAILED, Transaction,
    },
    spd::{Generation, Overlay, Serial, Spd},
};

/// One synchronous, bounded physical transaction on the selected bus route.
pub trait Bus {
    /// Executes the request once and reports the actual native outcome.
    fn execute(&mut self, transaction: &Transaction) -> Completion;
}

impl<F: FnMut(&Transaction) -> Completion> Bus for F {
    fn execute(&mut self, transaction: &Transaction) -> Completion {
        self(transaction)
    }
}

/// Runtime state of one identified physical SPD endpoint.
#[derive(Clone, Debug)]
pub struct Endpoint {
    address: u8,
    generation: Generation,
    overlay: Overlay,
    pointer: Location,
    hub: Hub,
    crc_dirty: bool,
}

impl Endpoint {
    /// Binds an SPD identity to its final, quiescent boot-probe state.
    ///
    /// `pointer` is an absolute NVM offset. For DDR4 its low byte is the
    /// current pointer inside whichever bus-wide page is selected. `mr11`
    /// and `mr18` are the native DDR5 hub registers, or zero for DDR3/DDR4.
    ///
    /// # Errors
    ///
    /// Rejects non-SPD addresses, out-of-range pointers and an I3C hub that
    /// cannot be addressed by this I2C controller.
    pub fn new(
        address: u8,
        spd: Spd<'_>,
        replacement: Serial,
        pointer: usize,
        mr11: u8,
        mr18: u8,
    ) -> Result<Self, TransportError> {
        if !(SPD_FIRST_ADDRESS..=SPD_LAST_ADDRESS).contains(&address)
            || pointer >= spd.generation().bytes()
        {
            return Err(TransportError::Endpoint);
        }
        let mut endpoint = Self {
            address,
            generation: spd.generation(),
            overlay: Overlay::new(spd, replacement),
            pointer: Location::Nvm(pointer),
            hub: Hub {
                addressing: HubAddressing::from_bits(mr11),
                configuration: HubConfiguration::from_bits(mr18),
                known: true,
                mode_uncertain: false,
            },
            crc_dirty: false,
        };
        if endpoint.generation == Generation::Ddr5 {
            if endpoint.hub.configuration.i3c() {
                return Err(TransportError::Interface);
            }
            endpoint.stop();
        }
        Ok(endpoint)
    }

    /// The native seven-bit address of this endpoint on its route.
    #[must_use]
    pub const fn address(&self) -> u8 {
        self.address
    }

    fn execute(&mut self, bus: &mut impl Bus, request: &Transaction, page: u8) -> Completion {
        if self.generation == Generation::Ddr5 && !self.hub.known && !self.reconcile_hub(bus) {
            return reject(bus, request);
        }
        if matches!(
            request.protocol,
            Protocol::ProcessCall | Protocol::I2cBlock | Protocol::BlockProcessCall
        ) {
            // These selectors have no defined AMD PIIX4 wire implementation.
            return reject(bus, request);
        }
        if self.generation == Generation::Ddr5
            && self.hub.addressing.two_bytes()
            && request.read
            && matches!(
                request.protocol,
                Protocol::ByteData | Protocol::WordData | Protocol::Block
            )
        {
            // These packets carry one address byte; two-byte mode requires an
            // address-only write followed by a current-address read instead.
            return reject(bus, request);
        }
        if request.receives_data() && self.crc_dirty && !self.refresh_crc(bus) {
            return Completion::failed();
        }
        if request.read && request.protocol == Protocol::Byte && !self.restore_pointer(bus) {
            return Completion::failed();
        }
        let mut result = bus.execute(request);
        if !request.read {
            self.observe_write(request, page, result.succeeded());
        } else if result.succeeded() {
            self.observe_read(request, &mut result, page);
        }
        self.stop();
        if self.generation == Generation::Ddr5 && !self.hub.known {
            self.reconcile_hub(bus);
            self.stop();
        }
        if self.crc_dirty {
            self.refresh_crc(bus);
        }
        result
    }

    fn observe_read(&mut self, request: &Transaction, result: &mut Completion, page: u8) {
        let mut at = match request.protocol {
            Protocol::Quick => return,
            Protocol::Byte => self.current(page),
            _ => self.addressed(request.command, None, page),
        };
        let native_count = result.length;
        if request.protocol == Protocol::Block {
            result.length = self.read_byte(at, native_count);
            at = self.advance_read(at);
        }
        let count = match request.protocol {
            Protocol::Byte | Protocol::ByteData => 1,
            Protocol::WordData => 2,
            _ => usize::from(native_count).min(BLOCK_BYTES),
        };
        for byte in &mut result.data[..count] {
            *byte = self.read_byte(at, *byte);
            at = self.advance_read(at);
        }
        self.set_pointer(at);
    }

    fn observe_write(&mut self, request: &Transaction, page: u8, succeeded: bool) {
        if request.protocol == Protocol::Quick {
            return;
        }
        let mut wire = [0; BLOCK_BYTES + 1];
        let count = if request.protocol == Protocol::Byte {
            0
        } else if request.protocol == Protocol::Block {
            wire[0] = request.length;
            let count = usize::from(request.length).min(BLOCK_BYTES);
            wire[1..=count].copy_from_slice(&request.data[..count]);
            count + 1
        } else {
            let count = if request.protocol == Protocol::WordData {
                2
            } else {
                1
            };
            wire[..count].copy_from_slice(&request.data[..count]);
            count
        };
        let address_bytes =
            usize::from(self.generation == Generation::Ddr5 && self.hub.addressing.two_bytes());
        if count < address_bytes {
            return;
        }
        let mut at = self.addressed(request.command, wire.first().copied(), page);
        let start = at;
        for &byte in &wire[address_bytes..count] {
            if let Location::Nvm(offset) = at {
                if self.generation == Generation::Ddr3
                    && (offset == HEADER || DDR3_SERIAL.contains(&offset))
                {
                    // Even an aggregate bus error can follow an accepted data
                    // byte. Readback, including write-protection effects, is
                    // the source of the checksum context.
                    self.crc_dirty = true;
                }
            } else {
                self.write_hub_register(at, byte, succeeded);
            }
            at = self.advance_write(at, start);
        }
        if succeeded {
            self.set_pointer(at);
        }
    }

    fn read_byte(&mut self, at: Location, physical: u8) -> u8 {
        if let Location::Nvm(offset) = at {
            self.overlay.observe_write(offset, &[physical]);
            self.overlay.read_byte(offset, physical)
        } else {
            self.observe_register(at, physical);
            physical
        }
    }

    fn observe_register(&mut self, at: Location, physical: u8) {
        match at {
            Location::Register(HUB_ADDRESSING) => {
                self.hub.addressing = HubAddressing::from_bits(physical);
            }
            Location::Register(HUB_CONFIGURATION) => {
                self.hub.configuration = HubConfiguration::from_bits(physical);
            }
            _ => {}
        }
    }

    fn write_hub_register(&mut self, at: Location, byte: u8, succeeded: bool) {
        if !matches!(at, Location::Register(HUB_ADDRESSING | HUB_CONFIGURATION)) {
            return;
        }
        self.hub.known = false;
        if succeeded {
            let value = if matches!(at, Location::Register(HUB_CONFIGURATION)) {
                // Interface selection is read-only; only CCCs change it.
                HubConfiguration::from_bits(byte)
                    .with_i3c(self.hub.configuration.i3c())
                    .into_bits()
            } else {
                byte
            };
            self.observe_register(at, value);
        } else if matches!(at, Location::Register(HUB_ADDRESSING)) {
            self.hub.mode_uncertain |=
                HubAddressing::from_bits(byte).two_bytes() != self.hub.addressing.two_bytes();
        } else if self.hub.addressing.two_bytes() {
            self.hub.mode_uncertain |= HubConfiguration::from_bits(byte).default_pointer()
                != self.hub.configuration.default_pointer();
        }
    }

    fn addressed(&self, command: u8, second: Option<u8>, page: u8) -> Location {
        match self.generation {
            Generation::Ddr3 => Location::Nvm(usize::from(command)),
            Generation::Ddr4 => {
                Location::Nvm(usize::from(page) * EEPROM_PAGE_BYTES + usize::from(command))
            }
            Generation::Ddr5 if command & HUB_NVM == 0 => {
                let high = if self.hub.addressing.two_bytes() {
                    usize::from(second.unwrap_or(0) & 1) * HUB_PAGE_BYTES
                } else {
                    0
                };
                Location::Register(high + usize::from(command))
            }
            Generation::Ddr5 => {
                let page = if self.hub.addressing.two_bytes() {
                    second.unwrap_or(0) & HUB_PAGE_MASK
                } else {
                    self.hub.addressing.page()
                };
                Location::Nvm(usize::from(page) * HUB_PAGE_BYTES + usize::from(command & !HUB_NVM))
            }
        }
    }

    fn current(&self, page: u8) -> Location {
        match (self.generation, self.pointer) {
            (Generation::Ddr4, Location::Nvm(offset)) => {
                Location::Nvm(usize::from(page) * EEPROM_PAGE_BYTES + offset % EEPROM_PAGE_BYTES)
            }
            _ => self.pointer,
        }
    }

    fn advance_read(&self, at: Location) -> Location {
        match at {
            Location::Nvm(offset) if self.generation != Generation::Ddr5 => Location::Nvm(
                offset / EEPROM_PAGE_BYTES * EEPROM_PAGE_BYTES + (offset + 1) % EEPROM_PAGE_BYTES,
            ),
            Location::Nvm(offset) if offset + 1 < self.generation.bytes() => {
                Location::Nvm(offset + 1)
            }
            Location::Register(offset) if offset + 1 < HUB_REGISTER_BYTES => {
                Location::Register(offset + 1)
            }
            _ => Location::End,
        }
    }

    fn advance_write(&self, at: Location, start: Location) -> Location {
        match (at, start) {
            (Location::Nvm(offset), Location::Nvm(first))
                if self.generation != Generation::Ddr5 =>
            {
                Location::Nvm(
                    first / WRITE_PAGE_BYTES * WRITE_PAGE_BYTES + (offset + 1) % WRITE_PAGE_BYTES,
                )
            }
            (Location::Nvm(offset), _) if (offset + 1) % WRITE_PAGE_BYTES == 0 => Location::End,
            _ => self.advance_read(at),
        }
    }

    fn set_pointer(&mut self, at: Location) {
        self.pointer = at;
    }

    fn stop(&mut self) {
        if self.generation == Generation::Ddr5 && self.hub.configuration.default_pointer() {
            self.pointer = if self.hub.configuration.default_address() == 0 {
                Location::Register(HUB_TEMPERATURE)
            } else {
                Location::End
            };
        }
    }

    fn restore_pointer(&mut self, bus: &mut impl Bus) -> bool {
        if self.generation == Generation::Ddr5 && self.hub.configuration.default_pointer() {
            return self.hub.configuration.default_address() == 0;
        }
        let mut pointer = request(self.address, Protocol::Byte, false, 0);
        pointer.command = match self.pointer {
            Location::Nvm(offset) if self.generation != Generation::Ddr5 => offset.to_le_bytes()[0],
            Location::Nvm(offset) => {
                if self.hub.addressing.two_bytes() {
                    pointer.protocol = Protocol::ByteData;
                    pointer.length = 1;
                    pointer.data[0] = (offset / HUB_PAGE_BYTES).to_le_bytes()[0];
                } else if offset / HUB_PAGE_BYTES != usize::from(self.hub.addressing.page()) {
                    // A sequential read can advance beyond the selected page.
                    // Set the page register before selecting the current byte.
                    let mode = self
                        .hub
                        .addressing
                        .with_page((offset / HUB_PAGE_BYTES).to_le_bytes()[0])
                        .into_bits();
                    if !self.select_hub_page(bus, mode) {
                        self.hub.known = false;
                        return false;
                    }
                    self.hub.addressing = HubAddressing::from_bits(mode);
                }
                HUB_NVM | (offset % HUB_PAGE_BYTES).to_le_bytes()[0]
            }
            Location::Register(offset) => {
                if self.hub.addressing.two_bytes() {
                    pointer.protocol = Protocol::ByteData;
                    pointer.data[0] = (offset / HUB_PAGE_BYTES).to_le_bytes()[0];
                }
                (offset % HUB_PAGE_BYTES).to_le_bytes()[0]
            }
            Location::End => return false,
        };
        pointer.control = pointer.protocol.selector();
        bus.execute(&pointer).succeeded()
    }

    fn refresh_crc(&mut self, bus: &mut impl Bus) -> bool {
        for _ in 0..READBACK_ATTEMPTS {
            let mut bytes = [0; 5];
            let mut complete = true;
            for (lane, offset) in [0, 122, 123, 124, 125].into_iter().enumerate() {
                let response =
                    bus.execute(&request(self.address, Protocol::ByteData, true, offset));
                if !response.succeeded() {
                    complete = false;
                    break;
                }
                bytes[lane] = response.data[0];
            }
            if complete {
                self.overlay.observe_write(HEADER, &bytes[..1]);
                self.overlay.observe_write(DDR3_SERIAL.start, &bytes[1..]);
                self.crc_dirty = false;
                return true;
            }
        }
        false
    }

    fn reconcile_hub(&mut self, bus: &mut impl Bus) -> bool {
        if self.hub.mode_uncertain
            || (self.hub.addressing.two_bytes() && self.hub.configuration.default_pointer())
        {
            return false;
        }
        let Some(mode) = self.read_hub_register(bus, HUB_ADDRESSING_BYTE) else {
            return false;
        };
        let addressing = HubAddressing::from_bits(mode);
        if addressing.two_bytes() != self.hub.addressing.two_bytes() {
            self.hub.mode_uncertain = true;
            return false;
        }
        self.hub.addressing = addressing;
        let select_zero = !addressing.two_bytes() && addressing.page() != 0;
        if select_zero && !self.select_hub_page(bus, addressing.with_page(0).into_bits()) {
            return false;
        }
        let configuration = self.read_hub_register(bus, HUB_CONFIGURATION_BYTE);
        let restored = !select_zero || self.select_hub_page(bus, mode);
        let Some(configuration) = configuration.filter(|_| restored) else {
            return false;
        };
        self.hub.configuration = HubConfiguration::from_bits(configuration);
        self.hub.known = !self.hub.configuration.i3c();
        self.hub.known
    }

    fn read_hub_register(&self, bus: &mut impl Bus, register: u8) -> Option<u8> {
        let mut read = request(self.address, Protocol::ByteData, true, register);
        if self.hub.addressing.two_bytes() {
            let pointer = request(self.address, Protocol::ByteData, false, register);
            if !bus.execute(&pointer).succeeded() {
                return None;
            }
            read.protocol = Protocol::Byte;
            read.control = read.protocol.selector();
        }
        let response = bus.execute(&read);
        response.succeeded().then_some(response.data[0])
    }

    fn select_hub_page(&self, bus: &mut impl Bus, mode: u8) -> bool {
        let mut select = request(self.address, Protocol::ByteData, false, HUB_ADDRESSING_BYTE);
        select.data[0] = mode;
        bus.execute(&select).succeeded()
            && self.read_hub_register(bus, HUB_ADDRESSING_BYTE) == Some(mode)
    }
}

/// Identified SPD endpoints sharing one physical controller bus segment.
#[derive(Clone, Debug)]
pub struct Transport {
    endpoints: Vec<Endpoint>,
    ddr4_page: u8,
}

impl Transport {
    /// Builds the route from its complete prepared inventory and native page.
    ///
    /// # Errors
    ///
    /// Rejects an invalid EE1004 page or duplicate physical addresses.
    pub fn new(ddr4_page: u8, endpoints: Vec<Endpoint>) -> Result<Self, TransportError> {
        if ddr4_page > 1
            || endpoints.iter().enumerate().any(|(index, endpoint)| {
                endpoints[..index]
                    .iter()
                    .any(|other| other.address == endpoint.address)
            })
        {
            return Err(TransportError::Endpoint);
        }
        Ok(Self {
            endpoints,
            ddr4_page,
        })
    }

    /// Proxies one guest transaction and substitutes only proven NVM lanes.
    ///
    /// Other targets execute their original transaction unchanged. An unknown
    /// SPD address fails rather than exposing an unbound DIMM through an alias.
    /// Additional address/page/readback operations carry no NVM programming
    /// data.
    pub fn execute(&mut self, bus: &mut impl Bus, transaction: &Transaction) -> Completion {
        let mut native = *transaction;
        // Completion is published only after all readback packets finish. The
        // service arms the native completion interrupt from the virtual latch.
        native.control &= !INTERRUPT_ENABLE;
        let transaction = &native;
        if transaction.address == HUB_BROADCAST && !transaction.read {
            let result = bus.execute(transaction);
            for endpoint in &mut self.endpoints {
                if endpoint.generation == Generation::Ddr5 {
                    // Broadcast CCCs can switch every hub's interface without
                    // an address-specific mode-register transaction.
                    endpoint.hub.known = false;
                    endpoint.hub.mode_uncertain = true;
                }
            }
            return result;
        }
        let has_ddr4 = self
            .endpoints
            .iter()
            .any(|endpoint| endpoint.generation == Generation::Ddr4);
        if has_ddr4 && (PAGE_ZERO_ADDRESS..=PAGE_ONE_ADDRESS).contains(&transaction.address) {
            let result = bus.execute(transaction);
            if let Some(page) = query_page(bus) {
                self.ddr4_page = page;
            }
            return result;
        }
        let Some(endpoint) = self
            .endpoints
            .iter_mut()
            .find(|endpoint| endpoint.address == transaction.address)
        else {
            if (SPD_FIRST_ADDRESS..=SPD_LAST_ADDRESS).contains(&transaction.address) {
                return reject(bus, transaction);
            }
            return bus.execute(transaction);
        };
        if endpoint.generation == Generation::Ddr4 {
            let Some(page) = query_page(bus) else {
                return Completion::failed();
            };
            self.ddr4_page = page;
        }
        endpoint.execute(bus, transaction, self.ddr4_page)
    }
}

/// Invalid endpoint inventory or an incompatible physical hub interface.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum TransportError {
    /// A route contains invalid addresses, pointers, pages or duplicates.
    #[error("invalid SPD endpoint inventory")]
    Endpoint,
    /// The SPD hub is using I3C rather than this host engine's I2C packets.
    #[error("the SPD hub is using I3C")]
    Interface,
}

#[derive(Clone, Copy, Debug)]
enum Location {
    Nvm(usize),
    Register(usize),
    End,
}

#[derive(Clone, Copy, Debug)]
struct Hub {
    addressing: HubAddressing,
    configuration: HubConfiguration,
    known: bool,
    mode_uncertain: bool,
}

#[bitfield(u8)]
struct HubAddressing {
    #[bits(3)]
    page: u8,
    two_bytes: bool,
    #[bits(4)]
    _reserved: u8,
}

#[bitfield(u8)]
struct HubConfiguration {
    _reserved: bool,
    _burst_length: bool,
    #[bits(2)]
    default_address: u8,
    default_pointer: bool,
    i3c: bool,
    _parity_disabled: bool,
    _pec: bool,
}

fn request(address: u8, protocol: Protocol, read: bool, command: u8) -> Transaction {
    Transaction {
        address,
        read,
        protocol,
        command,
        data: [0; BLOCK_BYTES],
        length: 1,
        control: protocol.selector(),
    }
}

fn query_page(bus: &mut impl Bus) -> Option<u8> {
    let result = bus.execute(&request(PAGE_ZERO_ADDRESS, Protocol::Byte, true, 0));
    if result.succeeded() {
        Some(0)
    } else if result.status & PAGE_QUERY_ERROR_MASK == STATUS_DEVICE_ERROR {
        Some(1)
    } else {
        None
    }
}

fn reject(bus: &mut impl Bus, transaction: &Transaction) -> Completion {
    if transaction.read {
        // Preserve a native terminal interrupt source even when the payload
        // cannot be bound to an identity; none of those bytes reaches a latch.
        bus.execute(transaction);
    }
    Completion::failed()
}

const SPD_FIRST_ADDRESS: u8 = 0x50;
const SPD_LAST_ADDRESS: u8 = 0x57;
const PAGE_ZERO_ADDRESS: u8 = 0x36;
const PAGE_ONE_ADDRESS: u8 = 0x37;
const EEPROM_PAGE_BYTES: usize = 256;
const WRITE_PAGE_BYTES: usize = 16;
const HUB_PAGE_BYTES: usize = 128;
const HUB_REGISTER_BYTES: usize = 256;
const HUB_PAGE_MASK: u8 = 7;
const HUB_NVM: u8 = 0x80;
const HUB_BROADCAST: u8 = 0x7e;
const HUB_ADDRESSING_BYTE: u8 = 11;
const HUB_ADDRESSING: usize = HUB_ADDRESSING_BYTE as usize;
const HUB_CONFIGURATION_BYTE: u8 = 18;
const HUB_CONFIGURATION: usize = HUB_CONFIGURATION_BYTE as usize;
const HUB_TEMPERATURE: usize = 49;
const HEADER: usize = 0;
const DDR3_SERIAL: core::ops::Range<usize> = 122..126;
const READBACK_ATTEMPTS: usize = 64;
const INTERRUPT_ENABLE: u8 = 1;
/// Status bits checked when distinguishing a clean device NACK (page 1) from
/// bus, host, or busy failures; ignores unrelated bits such as `INUSE`
/// (`0x40`).
const PAGE_QUERY_ERROR_MASK: u8 =
    STATUS_BUSY | STATUS_DEVICE_ERROR | STATUS_BUS_ERROR | STATUS_FAILED;

#[cfg(test)]
mod tests;
