use bt_hci::param::{AddrKind, BdAddr};

use crate::connection::ConnectionEvent;
use crate::prelude::SecurityLevel;
use crate::security_manager::crypto::{Check, Confirm, DHKey, MacKey, Nonce, PublicKey, PublicKeyX};
use crate::security_manager::pairing::{OobData, PairingData, PairingOps};
use crate::security_manager::types::{Command, PairingFeatures, UseOutOfBand};
use crate::security_manager::{Reason, TxPacket};
use crate::{Address, Error, IdentityResolvingKey, IoCapabilities, LongTermKey, PacketPool};

/// Result of an in-place FSM transition handled by the outer `handle_input` choke point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransitionOutcome {
    Continue,
    Success,
}

#[inline(never)]
pub(super) fn notify_pairing_failed<P: PacketPool, OPS: PairingOps<P>>(err: &Error, ops: &mut OPS) {
    if let Err(e) = ops.try_send_connection_event(ConnectionEvent::PairingFailed(err.clone())) {
        error!("[smp] Failed to send PairingFailed event: {:?}", e);
    }
}

#[inline(never)]
pub(super) fn notify_pairing_complete<P: PacketPool, OPS: PairingOps<P>>(pairing_data: &PairingData, ops: &mut OPS) {
    if let Some(bond) = pairing_data.bond_information.as_ref() {
        let pairing_bond = if pairing_data.want_bonding() {
            if let Err(e) = ops.try_update_bond_information(bond) {
                error!("[smp] Failed to update bond information: {:?}", e);
            }
            Some(bond.clone())
        } else {
            None
        };
        if let Err(e) = ops.try_send_connection_event(ConnectionEvent::PairingComplete {
            security_level: bond.security_level,
            bond: pairing_bond,
        }) {
            error!("[smp] Failed to send PairingComplete event: {:?}", e);
        }
    } else {
        error!("[smp] No bond information stored");
    }
}

pub(super) fn send_public_key<P: PacketPool, OPS: PairingOps<P>>(ops: &mut OPS) -> Result<(), Error> {
    let packet =
        make_public_key_packet::<P>(ops.public_key()).map_err(|_| Error::Security(Reason::InvalidParameters))?;
    if let Err(error) = ops.try_send_packet(packet) {
        error!("[smp] Failed to send public key {:?}", error);
        return Err(error);
    }
    Ok(())
}

pub(super) fn send_nonce<P: PacketPool, OPS: PairingOps<P>>(ops: &mut OPS, nonce: &Nonce) -> Result<(), Error> {
    let packet = make_pairing_random::<P>(nonce).map_err(|_| Error::Security(Reason::InvalidParameters))?;
    if let Err(error) = ops.try_send_packet(packet) {
        error!("[smp] Failed to send pairing random {:?}", error);
        return Err(error);
    }
    Ok(())
}

/// Verify peer's LESC OOB confirm value if peer OOB data was provided (Core Spec 2.3.5.6.3).
pub(super) fn verify_peer_oob_confirm(peer: &OobData, peer_public_key_x: &PublicKeyX) -> Result<(), Error> {
    let peer_has_oob = peer.random != [0; 16] || peer.confirm != [0; 16];
    if peer_has_oob {
        let peer_r = Nonce(u128::from_le_bytes(peer.random));
        let expected_c = peer_r.f4(peer_public_key_x, peer_public_key_x, 0);
        if expected_c.0.to_le_bytes() != peer.confirm {
            return Err(Error::Security(Reason::ConfirmValueFailed));
        }
    }
    Ok(())
}

/// Send local IRK and identity address to the peer.
#[inline(never)]
pub(super) fn send_irk_distribution<P: PacketPool, OPS: PairingOps<P>>(
    ops: &mut OPS,
    irk: &[u8; 16],
) -> Result<(), Error> {
    let packet = make_identity_information_packet(irk)?;
    ops.try_send_packet(packet)?;
    // Send the identity address (public or static random), not the RPA used for pairing.
    let identity_address = ops.local_identity_address()?;
    let packet = make_identity_address_information_packet(&identity_address)?;
    ops.try_send_packet(packet)
}

pub(super) fn store_identity_information(payload: &[u8], pairing_data: &mut PairingData) -> Result<(), Error> {
    let irk = IdentityResolvingKey::new(u128::from_le_bytes(
        payload.try_into().map_err(|_| Error::InvalidValue)?,
    ));
    if let Some(ref mut bond) = &mut pairing_data.bond_information {
        bond.identity.irk = irk;
    }
    trace!("[smp] Identity information: IRK: {:?}", irk);
    Ok(())
}

#[inline(never)]
pub(super) fn store_identity_address_information(payload: &[u8], pairing_data: &mut PairingData) -> Result<(), Error> {
    let addr_type = payload[0];
    let kind = if addr_type == 0 {
        AddrKind::PUBLIC
    } else if addr_type == 1 {
        AddrKind::RANDOM
    } else {
        error!("[smp] Invalid address type: {:?}", addr_type);
        return Err(Error::InvalidValue);
    };
    let addr = BdAddr::new(payload[1..7].try_into().map_err(|_| Error::InvalidValue)?);
    let identity_addr = Address::new(kind, addr);
    pairing_data.peer_address = identity_addr;
    if let Some(ref mut bond) = &mut pairing_data.bond_information {
        bond.identity.addr = identity_addr;
    }
    trace!(
        "[smp] Identity address information: addr_type: {:?}, addr: {:?}",
        addr_type,
        addr
    );
    Ok(())
}

/// Address type flag for legacy `c1` (`0` = public, `1` = random).
#[cfg(feature = "legacy-pairing")]
pub(super) fn addr_type_flag(addr: &Address) -> u8 {
    if addr.kind == AddrKind::PUBLIC {
        0
    } else {
        1
    }
}

/// Address bytes in MSO order for legacy `c1`.
#[cfg(feature = "legacy-pairing")]
pub(super) fn addr_bytes_mso(addr: &Address) -> [u8; 6] {
    let mut bytes = addr.addr.into_inner();
    bytes.reverse();
    bytes
}

/// Mask a legacy STK/LTK to the negotiated encryption key size (Core Spec Vol 3, Part H, 2.4.4).
#[cfg(feature = "legacy-pairing")]
pub(super) fn mask_legacy_key(key: u128, pairing_data: &PairingData) -> (LongTermKey, u8) {
    let negotiated_key_size = core::cmp::min(
        pairing_data.peer_features.maximum_encryption_key_size,
        pairing_data.local_features.maximum_encryption_key_size,
    );
    let masked = if negotiated_key_size >= 16 {
        key
    } else {
        key & ((1u128 << (negotiated_key_size as u32 * 8)) - 1)
    };
    (LongTermKey(masked), negotiated_key_size)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PassKeyEntryAction {
    Display,
    Input,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PairingMethod {
    JustWorks,
    NumericComparison,
    PassKeyEntry {
        central: PassKeyEntryAction,
        peripheral: PassKeyEntryAction,
    },
    OutOfBand,
}

impl PairingMethod {
    const CENTRAL_DISPLAYS: Self = Self::PassKeyEntry {
        central: PassKeyEntryAction::Display,
        peripheral: PassKeyEntryAction::Input,
    };

    const PERIPHERAL_DISPLAYS: Self = Self::PassKeyEntry {
        central: PassKeyEntryAction::Input,
        peripheral: PassKeyEntryAction::Display,
    };

    const BOTH_INPUT: Self = Self::PassKeyEntry {
        central: PassKeyEntryAction::Input,
        peripheral: PassKeyEntryAction::Input,
    };

    pub fn security_level(&self) -> SecurityLevel {
        match self {
            PairingMethod::JustWorks => SecurityLevel::Encrypted,
            _ => SecurityLevel::EncryptedAuthenticated,
        }
    }
}

pub fn choose_pairing_method(central: PairingFeatures, peripheral: PairingFeatures) -> PairingMethod {
    if matches!(central.use_oob, UseOutOfBand::Present) || matches!(peripheral.use_oob, UseOutOfBand::Present) {
        PairingMethod::OutOfBand
    } else if !central.security_properties.man_in_the_middle() && !peripheral.security_properties.man_in_the_middle() {
        PairingMethod::JustWorks
    } else {
        match (central.io_capabilities, peripheral.io_capabilities) {
            (IoCapabilities::NoInputNoOutput, _) | (_, IoCapabilities::NoInputNoOutput) => PairingMethod::JustWorks,
            (IoCapabilities::DisplayOnly, IoCapabilities::DisplayOnly) => PairingMethod::JustWorks,
            (IoCapabilities::DisplayOnly, IoCapabilities::DisplayYesNo) => PairingMethod::JustWorks,
            (IoCapabilities::DisplayOnly, IoCapabilities::KeyboardOnly) => PairingMethod::CENTRAL_DISPLAYS,
            (IoCapabilities::DisplayOnly, IoCapabilities::KeyboardDisplay) => PairingMethod::CENTRAL_DISPLAYS,
            (IoCapabilities::DisplayYesNo, IoCapabilities::DisplayOnly) => PairingMethod::JustWorks,
            (IoCapabilities::DisplayYesNo, IoCapabilities::DisplayYesNo) => PairingMethod::NumericComparison,
            (IoCapabilities::DisplayYesNo, IoCapabilities::KeyboardOnly) => PairingMethod::CENTRAL_DISPLAYS,
            (IoCapabilities::DisplayYesNo, IoCapabilities::KeyboardDisplay) => PairingMethod::NumericComparison,
            (IoCapabilities::KeyboardOnly, IoCapabilities::DisplayOnly) => PairingMethod::PERIPHERAL_DISPLAYS,
            (IoCapabilities::KeyboardOnly, IoCapabilities::DisplayYesNo) => PairingMethod::PERIPHERAL_DISPLAYS,
            (IoCapabilities::KeyboardOnly, IoCapabilities::KeyboardOnly) => PairingMethod::BOTH_INPUT,
            (IoCapabilities::KeyboardOnly, IoCapabilities::KeyboardDisplay) => PairingMethod::PERIPHERAL_DISPLAYS,
            (IoCapabilities::KeyboardDisplay, IoCapabilities::DisplayOnly) => PairingMethod::PERIPHERAL_DISPLAYS,
            (IoCapabilities::KeyboardDisplay, IoCapabilities::DisplayYesNo) => PairingMethod::NumericComparison,
            (IoCapabilities::KeyboardDisplay, IoCapabilities::KeyboardOnly) => PairingMethod::CENTRAL_DISPLAYS,
            (IoCapabilities::KeyboardDisplay, IoCapabilities::KeyboardDisplay) => PairingMethod::NumericComparison,
        }
    }
}

#[cfg(feature = "legacy-pairing")]
/// LE Legacy Pairing method selection.
/// Key difference from LESC: no Numeric Comparison. DisplayYesNo/DisplayYesNo maps to JustWorks.
pub fn choose_legacy_pairing_method(central: PairingFeatures, peripheral: PairingFeatures) -> PairingMethod {
    if matches!(central.use_oob, UseOutOfBand::Present) && matches!(peripheral.use_oob, UseOutOfBand::Present) {
        PairingMethod::OutOfBand
    } else if !central.security_properties.man_in_the_middle() && !peripheral.security_properties.man_in_the_middle() {
        PairingMethod::JustWorks
    } else {
        match (central.io_capabilities, peripheral.io_capabilities) {
            (IoCapabilities::NoInputNoOutput, _) | (_, IoCapabilities::NoInputNoOutput) => PairingMethod::JustWorks,
            (IoCapabilities::DisplayOnly, IoCapabilities::DisplayOnly) => PairingMethod::JustWorks,
            (IoCapabilities::DisplayOnly, IoCapabilities::DisplayYesNo) => PairingMethod::JustWorks,
            (IoCapabilities::DisplayOnly, IoCapabilities::KeyboardOnly) => PairingMethod::CENTRAL_DISPLAYS,
            (IoCapabilities::DisplayOnly, IoCapabilities::KeyboardDisplay) => PairingMethod::CENTRAL_DISPLAYS,
            (IoCapabilities::DisplayYesNo, IoCapabilities::DisplayOnly) => PairingMethod::JustWorks,
            (IoCapabilities::DisplayYesNo, IoCapabilities::DisplayYesNo) => PairingMethod::JustWorks,
            (IoCapabilities::DisplayYesNo, IoCapabilities::KeyboardOnly) => PairingMethod::CENTRAL_DISPLAYS,
            (IoCapabilities::DisplayYesNo, IoCapabilities::KeyboardDisplay) => PairingMethod::CENTRAL_DISPLAYS,
            (IoCapabilities::KeyboardOnly, IoCapabilities::DisplayOnly) => PairingMethod::PERIPHERAL_DISPLAYS,
            (IoCapabilities::KeyboardOnly, IoCapabilities::DisplayYesNo) => PairingMethod::PERIPHERAL_DISPLAYS,
            (IoCapabilities::KeyboardOnly, IoCapabilities::KeyboardOnly) => PairingMethod::BOTH_INPUT,
            (IoCapabilities::KeyboardOnly, IoCapabilities::KeyboardDisplay) => PairingMethod::PERIPHERAL_DISPLAYS,
            (IoCapabilities::KeyboardDisplay, IoCapabilities::DisplayOnly) => PairingMethod::PERIPHERAL_DISPLAYS,
            (IoCapabilities::KeyboardDisplay, IoCapabilities::DisplayYesNo) => PairingMethod::PERIPHERAL_DISPLAYS,
            (IoCapabilities::KeyboardDisplay, IoCapabilities::KeyboardOnly) => PairingMethod::CENTRAL_DISPLAYS,
            (IoCapabilities::KeyboardDisplay, IoCapabilities::KeyboardDisplay) => PairingMethod::CENTRAL_DISPLAYS,
        }
    }
}

pub fn prepare_packet<P: PacketPool>(command: Command) -> Result<TxPacket<P>, Error> {
    let packet = P::allocate().ok_or(Error::OutOfMemory)?;
    TxPacket::new(packet, command)
}

pub fn make_pairing_random<P: PacketPool>(nonce: &Nonce) -> Result<TxPacket<P>, Error> {
    let mut packet = prepare_packet::<P>(Command::PairingRandom)?;
    let response = packet.payload_mut();
    response.copy_from_slice(&nonce.0.to_le_bytes());
    Ok(packet)
}

pub fn make_public_key_packet<P: PacketPool>(public_key: &PublicKey) -> Result<TxPacket<P>, Error> {
    let mut packet = prepare_packet(Command::PairingPublicKey)?;
    let response = packet.payload_mut();
    response[..32].copy_from_slice(public_key.x.as_be_bytes());
    response[..32].reverse();
    response[32..64].copy_from_slice(public_key.y.as_be_bytes());
    response[32..64].reverse();
    Ok(packet)
}

pub fn make_dhkey_check_packet<P: PacketPool>(check: &Check) -> Result<TxPacket<P>, Error> {
    let mut packet = prepare_packet(Command::PairingDhKeyCheck)?;
    let response = packet.payload_mut();
    let bytes = check.0.to_le_bytes();
    response[..bytes.len()].copy_from_slice(&bytes);
    Ok(packet)
}

pub fn make_mac_and_ltk(
    dh_key: &DHKey,
    central_nonce: &Nonce,
    peripheral_nonce: &Nonce,
    central_address: Address,
    peripheral_address: Address,
) -> (MacKey, LongTermKey) {
    dh_key.f5(*central_nonce, *peripheral_nonce, central_address, peripheral_address)
}

pub fn make_confirm_packet<P: PacketPool>(confirm: &Confirm) -> Result<TxPacket<P>, Error> {
    let mut packet = prepare_packet::<P>(Command::PairingConfirm)?;
    let response = packet.payload_mut();
    response.copy_from_slice(&confirm.0.to_le_bytes());
    Ok(packet)
}

#[cfg(feature = "legacy-pairing")]
pub fn make_encryption_information_packet<P: PacketPool>(ltk: &LongTermKey) -> Result<TxPacket<P>, Error> {
    let mut packet = prepare_packet::<P>(Command::EncryptionInformation)?;
    let payload = packet.payload_mut();
    payload.copy_from_slice(&ltk.to_le_bytes());
    Ok(packet)
}

#[cfg(feature = "legacy-pairing")]
pub fn make_central_identification_packet<P: PacketPool>(ediv: u16, rand: &[u8; 8]) -> Result<TxPacket<P>, Error> {
    let mut packet = prepare_packet::<P>(Command::CentralIdentification)?;
    let payload = packet.payload_mut();
    payload[0..2].copy_from_slice(&ediv.to_le_bytes());
    payload[2..10].copy_from_slice(rand);
    Ok(packet)
}

pub fn make_identity_information_packet<P: PacketPool>(irk: &[u8; 16]) -> Result<TxPacket<P>, Error> {
    let mut packet = prepare_packet::<P>(Command::IdentityInformation)?;
    let payload = packet.payload_mut();
    payload.copy_from_slice(irk);
    Ok(packet)
}

pub fn make_identity_address_information_packet<P: PacketPool>(addr: &Address) -> Result<TxPacket<P>, Error> {
    let mut packet = prepare_packet::<P>(Command::IdentityAddressInformation)?;
    let payload = packet.payload_mut();
    let addr_type = if addr.kind == bt_hci::param::AddrKind::PUBLIC {
        0u8
    } else {
        1u8
    };
    payload[0] = addr_type;
    payload[1..7].copy_from_slice(addr.addr.raw());
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_manager::types::{AuthReq, BondingFlag};

    #[cfg(feature = "legacy-pairing")]
    #[test]
    fn legacy_no_numeric_comparison() {
        // In legacy pairing, DisplayYesNo + DisplayYesNo should be JustWorks (not NumericComparison)
        let central = PairingFeatures {
            io_capabilities: IoCapabilities::DisplayYesNo,
            use_oob: UseOutOfBand::NotPresent,
            security_properties: AuthReq::new_legacy(BondingFlag::NoBonding).with_mitm(),
            initiator_key_distribution: 0.into(),
            responder_key_distribution: 0.into(),
            maximum_encryption_key_size: 16,
        };
        let peripheral = PairingFeatures {
            io_capabilities: IoCapabilities::DisplayYesNo,
            use_oob: UseOutOfBand::NotPresent,
            security_properties: AuthReq::new_legacy(BondingFlag::NoBonding).with_mitm(),
            initiator_key_distribution: 0.into(),
            responder_key_distribution: 0.into(),
            maximum_encryption_key_size: 16,
        };
        assert_eq!(
            choose_legacy_pairing_method(central, peripheral),
            PairingMethod::JustWorks
        );
        // LESC would produce NumericComparison
        assert_eq!(
            choose_pairing_method(central, peripheral),
            PairingMethod::NumericComparison
        );
    }

    #[cfg(feature = "legacy-pairing")]
    #[test]
    fn legacy_keyboard_display_combos() {
        let make = |io: IoCapabilities| PairingFeatures {
            io_capabilities: io,
            use_oob: UseOutOfBand::NotPresent,
            security_properties: AuthReq::new_legacy(BondingFlag::NoBonding).with_mitm(),
            initiator_key_distribution: 0.into(),
            responder_key_distribution: 0.into(),
            maximum_encryption_key_size: 16,
        };
        // KeyboardDisplay + DisplayYesNo -> PERIPHERAL_DISPLAYS in legacy (NumericComparison in LESC)
        assert_eq!(
            choose_legacy_pairing_method(
                make(IoCapabilities::KeyboardDisplay),
                make(IoCapabilities::DisplayYesNo)
            ),
            PairingMethod::PERIPHERAL_DISPLAYS
        );
        // KeyboardDisplay + KeyboardDisplay -> CENTRAL_DISPLAYS in legacy (NumericComparison in LESC)
        assert_eq!(
            choose_legacy_pairing_method(
                make(IoCapabilities::KeyboardDisplay),
                make(IoCapabilities::KeyboardDisplay)
            ),
            PairingMethod::CENTRAL_DISPLAYS
        );
    }

    #[test]
    fn oob_used() {
        for p_oob in 0..1 {
            for c_oob in 0..1 {
                let p_oob = if p_oob == 1 {
                    UseOutOfBand::Present
                } else {
                    UseOutOfBand::NotPresent
                };
                let c_oob = if c_oob == 1 {
                    UseOutOfBand::Present
                } else {
                    UseOutOfBand::NotPresent
                };
                for p in 0u8..5 {
                    for c in 0u8..5 {
                        let peripheral = PairingFeatures {
                            io_capabilities: p.try_into().unwrap(),
                            use_oob: p_oob,
                            security_properties: AuthReq::new(BondingFlag::NoBonding),
                            initiator_key_distribution: 0.into(),
                            responder_key_distribution: 0.into(),
                            maximum_encryption_key_size: 16,
                        };
                        let mut central = peripheral.clone();
                        central.use_oob = c_oob;
                        central.io_capabilities = c.try_into().unwrap();
                        if p_oob == UseOutOfBand::NotPresent && c_oob == UseOutOfBand::NotPresent {
                            assert_ne!(choose_pairing_method(central, peripheral), PairingMethod::OutOfBand);
                        } else {
                            assert_eq!(choose_pairing_method(central, peripheral), PairingMethod::OutOfBand);
                        }
                    }
                }
            }
        }
    }
}
