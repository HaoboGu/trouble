//! This test is for the gatt_service derive macro. It will check that all attributes and arguments are able to be processed by the macro

use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use trouble_host::prelude::*;

#[gatt_service(uuid = "7e701cf1-b1df-42a1-bb5f-6a1028c793b0")]
struct CustomService {
    #[characteristic(uuid = "2a37", read, write)]
    short_uuid: u8,
    #[characteristic(uuid = "7e711cf1-b1df-42a1-bb5f-6a1028c793b0", write_without_response, indicate)]
    long_uuid: f32,
    #[characteristic(uuid = "2a38", read, notify)]
    notify: [u8; 8],
    non_characteristic_field: u8,
}

#[gatt_service(uuid = "7e721cf1-b1df-42a1-bb5f-6a1028c793b0")]
struct UnbackedService {
    #[characteristic(uuid = "2a39", notify, unbacked)]
    stream_vec: heapless::Vec<u8, 244>,
    #[descriptor(uuid = "2908", read, value = [0u8, 1u8])]
    #[characteristic(uuid = "2a3a", notify, unbacked, permissions(encrypted))]
    stream_raw: [u8],
}

#[tokio::test]
async fn gatt_service_derive() {
    let mut table: AttributeTable<NoopRawMutex, 10> = AttributeTable::new();
    let service = CustomService::new(&mut table);

    // Check all fields of service have been generated and are accessible
    let _handle = service.handle;
    let _non_characteristic_field = service.non_characteristic_field;
    let _characteristic_short_uuid = service.short_uuid;
    let _characteristic_long_uuid = service.long_uuid;
    let _notify = service.notify;
}

#[tokio::test]
async fn gatt_service_unbacked_allocates_no_static_cell() {
    // Constructing the service twice would panic on `StaticCell::init` if a
    // backing buffer were allocated for the 244-byte `heapless::Vec`.
    for _ in 0..2 {
        let mut table: AttributeTable<NoopRawMutex, 16> = AttributeTable::new();
        let service = UnbackedService::new(&mut table);

        assert_eq!(table.get(&service.stream_vec), Err(Error::NotSupported));
        assert_eq!(
            table.set(&service.stream_vec, &heapless::Vec::new()),
            Err(Error::NotSupported)
        );
        assert_eq!(table.set(&service.stream_raw, &[][..]), Err(Error::NotSupported));
        assert!(service.stream_vec.cccd_handle.is_some());
        assert!(service.stream_raw.cccd_handle.is_some());
    }
}
