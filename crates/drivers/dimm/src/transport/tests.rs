//! Native bus replay, shared-page addressing and accepted-write readback.

use alloc::{vec, vec::Vec};

use super::{Bus, Endpoint, Location, Transport, request};
use crate::{
    proxy::{BLOCK_BYTES, Completion, Protocol, STATUS_COMPLETE, STATUS_DEVICE_ERROR, Transaction},
    spd::{Generation, Overlay, Serial, Spd},
};

const ORIGINAL: Serial = Serial::new([1, 2, 3, 4]);
const REPLACEMENT: Serial = Serial::new([0x51, 0x62, 0x73, 0x84]);

fn image(generation: Generation) -> [u8; 1024] {
    let mut bytes = [0; 1024];
    bytes[1] = 0x10;
    bytes[2] = generation.memory_type();
    let serial = generation.serial_offset();
    bytes[serial..serial + 4].copy_from_slice(&ORIGINAL.bytes());
    bytes
}

fn endpoint(generation: Generation, address: u8, mr11: u8, mr18: u8) -> Endpoint {
    Endpoint::new(
        address,
        Spd::parse(&image(generation)).unwrap(),
        REPLACEMENT,
        0,
        mr11,
        mr18,
    )
    .unwrap()
}

fn completion(bytes: &[u8]) -> Completion {
    let mut result = Completion {
        status: STATUS_COMPLETE,
        data: [0; BLOCK_BYTES],
        length: u8::try_from(bytes.len()).unwrap(),
    };
    result.data[..bytes.len()].copy_from_slice(bytes);
    result
}

struct Eeprom {
    bytes: [u8; 1024],
    pointer: usize,
    page: u8,
    protect: bool,
    select_nack: bool,
    requests: Vec<Transaction>,
}

impl Eeprom {
    fn new(generation: Generation) -> Self {
        Self {
            bytes: image(generation),
            pointer: 0,
            page: 0,
            protect: false,
            select_nack: false,
            requests: Vec::new(),
        }
    }
}

impl Bus for Eeprom {
    fn execute(&mut self, transaction: &Transaction) -> Completion {
        self.requests.push(*transaction);
        if (0x36..=0x37).contains(&transaction.address) {
            if transaction.read {
                return if self.page == 0 {
                    completion(&[0xff])
                } else {
                    Completion {
                        status: STATUS_DEVICE_ERROR,
                        ..Completion::failed()
                    }
                };
            }
            self.page = transaction.address - 0x36;
            return if self.select_nack {
                Completion {
                    status: STATUS_DEVICE_ERROR,
                    ..Completion::failed()
                }
            } else {
                completion(&[])
            };
        }
        if transaction.protocol == Protocol::Quick {
            return completion(&[]);
        }
        if !transaction.read {
            self.pointer = usize::from(transaction.command);
            if transaction.protocol != Protocol::Byte {
                for &byte in &transaction.data[..usize::from(transaction.length)] {
                    if !self.protect {
                        self.bytes[usize::from(self.page) * 256 + self.pointer] = byte;
                    }
                    self.pointer = self.pointer / 16 * 16 + (self.pointer + 1) % 16;
                }
            }
            return completion(&[]);
        }
        if transaction.protocol != Protocol::Byte {
            self.pointer = usize::from(transaction.command);
        }
        let count = match transaction.protocol {
            Protocol::WordData => 2,
            Protocol::Block => {
                let count = usize::from(self.bytes[usize::from(self.page) * 256 + self.pointer]);
                self.pointer = (self.pointer + 1) % 256;
                if count > BLOCK_BYTES {
                    return Completion::failed();
                }
                count
            }
            _ => 1,
        };
        let mut bytes = [0; BLOCK_BYTES];
        for byte in &mut bytes[..count] {
            *byte = self.bytes[usize::from(self.page) * 256 + self.pointer];
            self.pointer = (self.pointer + 1) % 256;
        }
        completion(&bytes[..count])
    }
}

#[test]
fn random_current_and_boundary_word_reads_share_one_serial() {
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr3, 0x50, 0, 0)]).unwrap();
    let mut bus = Eeprom::new(Generation::Ddr3);
    bus.bytes[121] = 0xee;
    let word = transport.execute(&mut bus, &request(0x50, Protocol::WordData, true, 121));
    assert_eq!(&word.data[..2], &[0xee, 0x51]);
    let receive = transport.execute(&mut bus, &request(0x50, Protocol::Byte, true, 0xff));
    assert_eq!(receive.data[0], 0x62);
    let random = transport.execute(&mut bus, &request(0x50, Protocol::ByteData, true, 125));
    assert_eq!(random.data[0], 0x84);
    assert!(
        bus.requests
            .iter()
            .filter(|request| !request.read)
            .all(|request| request.protocol == Protocol::Byte)
    );
}

#[test]
fn ddr4_page_selection_is_shared_and_reconciles_nack() {
    let mut transport = Transport::new(
        0,
        vec![
            endpoint(Generation::Ddr4, 0x50, 0, 0),
            endpoint(Generation::Ddr4, 0x51, 0, 0),
        ],
    )
    .unwrap();
    let mut bus = Eeprom::new(Generation::Ddr4);
    bus.select_nack = true;
    let selection = transport.execute(&mut bus, &request(0x37, Protocol::Byte, false, 0));
    assert_eq!(selection.status, STATUS_DEVICE_ERROR);
    for address in [0x50, 0x51] {
        assert_eq!(
            transport
                .execute(&mut bus, &request(address, Protocol::ByteData, true, 0x45))
                .data[0],
            0x51
        );
    }
    bus.page = 0;
    bus.bytes[0x45] = 0xba;
    assert_eq!(
        transport
            .execute(&mut bus, &request(0x50, Protocol::ByteData, true, 0x45))
            .data[0],
        0xba
    );
}

#[test]
fn block_count_at_an_eeprom_serial_offset_is_an_nvm_lane() {
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr3, 0x50, 0, 0)]).unwrap();
    let mut bus = Eeprom::new(Generation::Ddr3);
    let response = transport.execute(&mut bus, &request(0x50, Protocol::Block, true, 122));
    assert_eq!(response.length, 0x51);
    assert_eq!(response.data[0], 0x62);
    assert_eq!(response.data[1], 0);
    assert_eq!(bus.pointer, 124);
}

#[test]
fn accepted_and_write_protected_serial_writes_use_live_crc_context() {
    for protected in [false, true] {
        let initial = image(Generation::Ddr3);
        let mut transport =
            Transport::new(0, vec![endpoint(Generation::Ddr3, 0x50, 0, 0)]).unwrap();
        let mut bus = Eeprom::new(Generation::Ddr3);
        bus.protect = protected;
        bus.bytes[126] = 0x6a;
        let mut write = request(0x50, Protocol::ByteData, false, 122);
        write.data[0] = 0x33;
        assert!(transport.execute(&mut bus, &write).succeeded());
        let mut expected = Overlay::new(Spd::parse(&initial).unwrap(), REPLACEMENT);
        expected.observe_write(122, &[if protected { 1 } else { 0x33 }]);
        let crc = transport.execute(&mut bus, &request(0x50, Protocol::ByteData, true, 126));
        assert_eq!(crc.data[0], expected.read_byte(126, 0x6a));
        assert_eq!(
            transport
                .execute(&mut bus, &request(0x50, Protocol::ByteData, true, 122))
                .data[0],
            0x51
        );
        assert!(!transport.endpoints[0].crc_dirty);
    }
}

#[test]
fn ddr5_registers_and_default_temperature_pointer_remain_physical() {
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr5, 0x50, 4, 0)]).unwrap();
    let mut mode = 4;
    let mut configuration = 0;
    let mut bus = |transaction: &Transaction| {
        if transaction.read {
            match transaction.command {
                11 => completion(&[mode]),
                18 => completion(&[configuration]),
                _ => completion(&[0x5a, 0xa5]),
            }
        } else {
            match transaction.command {
                11 => mode = transaction.data[0],
                18 => configuration = transaction.data[0],
                _ => {}
            }
            completion(&[])
        }
    };
    assert_eq!(
        transport
            .execute(&mut bus, &request(0x50, Protocol::WordData, true, 0x85))
            .data[..2],
        [0x51, 0x62]
    );
    assert_eq!(
        transport
            .execute(&mut bus, &request(0x50, Protocol::WordData, true, 0x31))
            .data[..2],
        [0x5a, 0xa5]
    );
    let mut configure = request(0x50, Protocol::ByteData, false, 18);
    configure.data[0] = 0x10;
    transport.execute(&mut bus, &configure);
    let mut native_requests = Vec::new();
    let mut bus = |transaction: &Transaction| {
        native_requests.push(*transaction);
        completion(&[0x39])
    };
    let temperature = transport.execute(&mut bus, &request(0x50, Protocol::Byte, true, 0x85));
    assert_eq!(temperature.data[0], 0x39);
    assert_eq!(native_requests.len(), 1);
}

#[test]
fn ddr5_two_address_packets_use_jedec_byte_order() {
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr5, 0x50, 8, 0)]).unwrap();
    let mut set_pointer = request(0x50, Protocol::ByteData, false, 0x85);
    set_pointer.data[0] = 4;
    let mut bus = |transaction: &Transaction| {
        if transaction.read {
            completion(&[1])
        } else {
            completion(&[])
        }
    };
    transport.execute(&mut bus, &set_pointer);
    assert!(matches!(transport.endpoints[0].pointer, Location::Nvm(517)));
    assert_eq!(
        transport
            .execute(&mut bus, &request(0x50, Protocol::Byte, true, 0))
            .data[0],
        0x51
    );
    assert!(
        !transport
            .execute(&mut bus, &request(0x50, Protocol::ByteData, true, 0x85))
            .succeeded()
    );
}

#[test]
fn non_spd_targets_execute_once_with_unmodified_results() {
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr3, 0x50, 0, 0)]).unwrap();
    let mut seen = Vec::new();
    let original = request(0x18, Protocol::WordData, true, 5);
    let native = completion(&[0x12, 0x34]);
    let mut bus = |transaction: &Transaction| {
        seen.push(*transaction);
        native
    };
    assert_eq!(transport.execute(&mut bus, &original), native);
    assert_eq!(seen, vec![original]);
}

#[test]
fn native_error_does_not_publish_payload_bytes() {
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr3, 0x50, 0, 0)]).unwrap();
    let native = Completion {
        status: STATUS_DEVICE_ERROR,
        ..completion(&[1, 2])
    };
    assert_eq!(
        transport.execute(
            &mut |_: &Transaction| native,
            &request(0x50, Protocol::WordData, true, 122)
        ),
        native
    );
}

#[test]
fn every_native_packet_masks_guest_interrupt_enable_until_publication() {
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr3, 0x50, 0, 0)]).unwrap();
    let mut bus = Eeprom::new(Generation::Ddr3);
    let mut write = request(0x50, Protocol::ByteData, false, 122);
    write.control |= 1;
    write.data[0] = 0x19;
    transport.execute(&mut bus, &write);
    let mut receive = request(0x50, Protocol::Byte, true, 0);
    receive.control |= 1;
    transport.execute(&mut bus, &receive);
    assert!(bus.requests.len() > 2);
    assert!(bus.requests.iter().all(|packet| packet.control & 1 == 0));
}

#[test]
fn unbound_spd_reads_keep_native_completion_but_discard_the_identity() {
    let mut transport = Transport::new(0, Vec::new()).unwrap();
    let mut reads = Vec::new();
    let mut bus = |transaction: &Transaction| {
        reads.push(*transaction);
        completion(&ORIGINAL.bytes())
    };
    let original = request(0x50, Protocol::WordData, true, 122);
    let response = transport.execute(&mut bus, &original);
    assert_eq!(response, Completion::failed());
    assert_eq!(reads, vec![original]);
}

#[test]
fn failed_ddr5_address_mode_change_never_relabels_native_serial_data() {
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr5, 0x50, 0, 0)]).unwrap();
    let mut change = request(0x50, Protocol::ByteData, false, 11);
    change.data[0] = 8;
    let mut packets = Vec::new();
    let mut bus = |transaction: &Transaction| {
        packets.push(*transaction);
        if transaction.read {
            completion(&ORIGINAL.bytes())
        } else {
            Completion {
                status: STATUS_DEVICE_ERROR,
                ..Completion::failed()
            }
        }
    };
    transport.execute(&mut bus, &change);
    assert!(!transport.endpoints[0].hub.known);
    let read = request(0x50, Protocol::WordData, true, 0x85);
    assert_eq!(transport.execute(&mut bus, &read), Completion::failed());
    assert_eq!(packets, vec![change, read]);
}

#[test]
fn failed_ddr5_page_change_recovers_only_through_native_readback() {
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr5, 0x50, 0, 0)]).unwrap();
    let mut mode = 0;
    let mut fail_first_write = true;
    let mut bus = |transaction: &Transaction| {
        if transaction.read {
            match transaction.command {
                11 => completion(&[mode]),
                18 => completion(&[0]),
                _ => completion(&ORIGINAL.bytes()),
            }
        } else {
            if transaction.command == 11 {
                mode = transaction.data[0];
            }
            if core::mem::take(&mut fail_first_write) {
                Completion {
                    status: STATUS_DEVICE_ERROR,
                    ..Completion::failed()
                }
            } else {
                completion(&[])
            }
        }
    };
    let mut page = request(0x50, Protocol::ByteData, false, 11);
    page.data[0] = 4;
    assert!(!transport.execute(&mut bus, &page).succeeded());
    assert!(transport.endpoints[0].hub.known);
    assert_eq!(transport.endpoints[0].hub.addressing.page(), 4);
    let serial = transport.execute(&mut bus, &request(0x50, Protocol::WordData, true, 0x85));
    assert_eq!(&serial.data[..2], &[0x51, 0x62]);
}

#[test]
fn ddr5_broadcast_mode_change_invalidates_every_endpoint_on_its_route() {
    let mut transport = Transport::new(
        0,
        vec![
            endpoint(Generation::Ddr5, 0x50, 0, 0),
            endpoint(Generation::Ddr5, 0x51, 0, 0),
        ],
    )
    .unwrap();
    let mut bus = |_: &Transaction| completion(&ORIGINAL.bytes());
    transport.execute(&mut bus, &request(0x7e, Protocol::Byte, false, 0x29));
    for address in [0x50, 0x51] {
        assert_eq!(
            transport.execute(&mut bus, &request(address, Protocol::WordData, true, 0x85)),
            Completion::failed()
        );
    }
}

#[test]
fn ddr4_page_one_read_succeeds_when_status_carries_inuse_bit() {
    const INUSE: u8 = 0x40;
    let mut eeprom = Eeprom::new(Generation::Ddr4);
    let mut transport = Transport::new(0, vec![endpoint(Generation::Ddr4, 0x50, 0, 0)]).unwrap();
    let mut bus = |transaction: &Transaction| {
        let mut response = eeprom.execute(transaction);
        response.status |= INUSE;
        response
    };
    let select = transport.execute(&mut bus, &request(0x37, Protocol::Byte, false, 0));
    assert!(select.succeeded());
    // DDR4 serial starts at absolute offset 325 (page 1, offset 69).
    let serial = transport.execute(&mut bus, &request(0x50, Protocol::WordData, true, 69));
    assert!(serial.succeeded());
    assert_eq!(&serial.data[..2], &[0x51, 0x62]);
}
