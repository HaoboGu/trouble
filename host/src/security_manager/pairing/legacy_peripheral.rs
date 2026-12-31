use crate::codec::{Decode, Encode};
use crate::connection::ConnectionEvent;
use crate::security_manager::pairing::util::{
    addr_bytes_mso, addr_type_flag, choose_legacy_pairing_method, make_central_identification_packet,
    make_encryption_information_packet, make_pairing_random, mask_legacy_key, notify_pairing_complete,
    notify_pairing_failed, prepare_packet, send_irk_distribution, store_identity_address_information,
    store_identity_information, PairingMethod, PassKeyEntryAction, TransitionOutcome,
};
use crate::security_manager::pairing::{Event, Input, PairingData, PairingOps};
use crate::security_manager::types::{AuthReq, Command, PairingFeatures, PassKey};
use crate::security_manager::{crypto, Reason};
use crate::{Error, IoCapabilities, LongTermKey, PacketPool};

/// Sub-step within the legacy confirm/random exchange phase.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum ConfirmStep {
    PassKeyInput,
    OobData,
    PairingConfirm,
    PairingRandom,
}

/// Data owned strictly by [`Pairing::Confirm`] and mutated in place across confirm/random steps.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct LegacyConfirm {
    step: ConfirmStep,
    /// Stored Mconfirm (or early `PairingConfirm` received before passkey input).
    peer_confirm: Option<[u8; 16]>,
    /// TK: 0 for JustWorks, passkey value for PassKey Entry, OOB random for OOB.
    tk: u128,
    /// Peripheral's random (Srand).
    local_nonce: u128,
    /// Pairing Request command bytes (opcode + 6 feature bytes).
    preq: [u8; 7],
    /// Pairing Response command bytes (opcode + 6 feature bytes).
    pres: [u8; 7],
}

enum ConfirmOutcome {
    Stay,
    LinkEncrypted,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) enum Pairing {
    WaitingPairingRequest,
    Confirm(LegacyConfirm),
    WaitingLinkEncrypted,
    WaitingIdentitityInformation,
    WaitingIdentitityAddressInformation,
    ReceivingKeys { phase: u8 },
    Success,
    Error(Error),
}

impl Pairing {
    pub fn result(&self) -> Option<Result<(), Error>> {
        match self {
            Self::Success => Some(Ok(())),
            Self::Error(e) => Some(Err(e.clone())),
            _ => None,
        }
    }

    pub(crate) fn mark_timeout(&mut self) {
        if matches!(self, Self::Success | Self::Error(_)) {
            return;
        }
        *self = Self::Error(Error::Timeout);
    }

    pub fn new() -> Self {
        Self::WaitingPairingRequest
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        matches!(
            self,
            Self::WaitingIdentitityInformation
                | Self::WaitingIdentitityAddressInformation
                | Self::ReceivingKeys { .. }
                | Self::Success
        )
    }

    // --- FSM core ---

    #[inline(never)]
    pub(super) fn handle_input<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        input: &Input<'_>,
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        match self.transition::<P, OPS>(input, pairing_data, ops) {
            Ok(TransitionOutcome::Continue) => {}
            Ok(TransitionOutcome::Success) => {
                notify_pairing_complete(pairing_data, ops);
                *self = Self::Success;
            }
            Err(err) => {
                notify_pairing_failed(&err, ops);
                *self = Self::Error(err);
            }
        }
        self.result().unwrap_or(Ok(()))
    }

    fn transition<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        input: &Input<'_>,
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<TransitionOutcome, Error> {
        match input {
            Input::Command(Command::KeypressNotification, _) => return Ok(TransitionOutcome::Continue),
            Input::Command(Command::PairingFailed, payload) => {
                let reason = Reason::try_from(payload[0]).unwrap_or(Reason::UnspecifiedReason);
                warn!("[smp legacy peripheral] Peer sent PairingFailed: {:?}", reason);
                return Err(Error::Security(reason));
            }
            _ => {}
        }

        if let Self::Confirm(confirm) = self {
            match Self::transition_confirm(confirm, input, pairing_data, ops)? {
                ConfirmOutcome::Stay => return Ok(TransitionOutcome::Continue),
                ConfirmOutcome::LinkEncrypted => {
                    *self = Self::WaitingLinkEncrypted;
                    return Ok(TransitionOutcome::Continue);
                }
            }
        }

        match (&*self, input) {
            (Self::WaitingPairingRequest, Input::Command(Command::PairingRequest, payload)) => {
                self.handle_pairing_request(payload, ops, pairing_data)?;
                Ok(TransitionOutcome::Continue)
            }
            (Self::WaitingIdentitityInformation, Input::Command(Command::IdentityInformation, payload)) => {
                store_identity_information(payload, pairing_data)?;
                *self = Self::WaitingIdentitityAddressInformation;
                Ok(TransitionOutcome::Continue)
            }
            (
                Self::WaitingIdentitityAddressInformation,
                Input::Command(Command::IdentityAddressInformation, payload),
            ) => {
                store_identity_address_information(payload, pairing_data)?;
                Ok(TransitionOutcome::Success)
            }
            (Self::ReceivingKeys { phase: 0 }, Input::Command(Command::EncryptionInformation, payload)) => {
                let _: [u8; 16] = (*payload).try_into().map_err(|_| Error::InvalidValue)?;
                trace!("[smp legacy] Received LTK from central");
                *self = Self::ReceivingKeys { phase: 1 };
                Ok(TransitionOutcome::Continue)
            }
            (Self::ReceivingKeys { phase: 1 }, Input::Command(Command::CentralIdentification, payload)) => {
                if payload.len() < 10 {
                    return Err(Error::Security(Reason::InvalidParameters));
                }
                // Central's EDIV/Rand received but not stored in bond — the bond retains the
                // peripheral's own LTK/EDIV/Rand (set in send_all_keys) for re-encryption.
                trace!("[smp legacy] Received EDIV/Rand from central");
                if pairing_data.peer_features.initiator_key_distribution.identity_key() {
                    *self = Self::WaitingIdentitityInformation;
                    Ok(TransitionOutcome::Continue)
                } else {
                    Ok(TransitionOutcome::Success)
                }
            }
            (Self::WaitingPairingRequest, Input::Event(Event::LinkEncryptedResult(true))) => {
                self.handle_link_encrypted_success(true, pairing_data, ops)
            }
            (Self::WaitingLinkEncrypted, Input::Event(Event::LinkEncryptedResult(true))) => {
                self.handle_link_encrypted_success(false, pairing_data, ops)
            }
            (
                Self::WaitingPairingRequest | Self::WaitingLinkEncrypted,
                Input::Event(Event::LinkEncryptedResult(false)),
            ) => {
                error!("[smp legacy peripheral] Link encryption failed!");
                Err(Error::Security(Reason::KeyRejected))
            }
            (_, Input::Event(Event::PassKeyConfirm | Event::PassKeyCancel | Event::PassKeyInput(_))) => {
                Ok(TransitionOutcome::Continue)
            }
            _ => Err(Error::InvalidState),
        }
    }

    fn transition_confirm<P: PacketPool, OPS: PairingOps<P>>(
        confirm: &mut LegacyConfirm,
        input: &Input<'_>,
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<ConfirmOutcome, Error> {
        match (confirm.step, input) {
            (ConfirmStep::OobData, Input::Event(Event::OobDataReceived { local, .. })) => {
                confirm.tk = u128::from_le_bytes(local.random);
                confirm.local_nonce = 0;
                confirm.step = ConfirmStep::PairingConfirm;
                Ok(ConfirmOutcome::Stay)
            }
            (ConfirmStep::PassKeyInput, Input::Command(Command::PairingConfirm, payload)) => {
                let confirm_bytes: [u8; size_of::<u128>()] = (*payload).try_into().map_err(|_| Error::InvalidValue)?;
                confirm.peer_confirm = Some(confirm_bytes);
                Ok(ConfirmOutcome::Stay)
            }
            (ConfirmStep::PairingConfirm, Input::Command(Command::PairingConfirm, payload)) => {
                let peer_confirm: [u8; 16] = (*payload)
                    .try_into()
                    .map_err(|_| Error::Security(Reason::InvalidParameters))?;
                confirm.peer_confirm = Some(peer_confirm);
                Self::send_sconfirm(ops, pairing_data, confirm)?;
                confirm.step = ConfirmStep::PairingRandom;
                Ok(ConfirmOutcome::Stay)
            }
            (ConfirmStep::PairingRandom, Input::Command(Command::PairingRandom, payload)) => {
                Self::handle_pairing_random(confirm, payload, ops, pairing_data)?;
                Ok(ConfirmOutcome::LinkEncrypted)
            }
            (ConfirmStep::PassKeyInput, Input::Event(Event::PassKeyInput(passkey))) => {
                confirm.tk = *passkey as u128;
                confirm.local_nonce = 0;
                if confirm.peer_confirm.is_some() {
                    Self::send_sconfirm(ops, pairing_data, confirm)?;
                    confirm.step = ConfirmStep::PairingRandom;
                } else {
                    confirm.step = ConfirmStep::PairingConfirm;
                }
                Ok(ConfirmOutcome::Stay)
            }
            (ConfirmStep::PassKeyInput, Input::Event(Event::PassKeyCancel)) => {
                Err(Error::Security(Reason::PasskeyEntryFailed))
            }
            (_, Input::Event(Event::PassKeyConfirm | Event::PassKeyCancel | Event::PassKeyInput(_))) => {
                Ok(ConfirmOutcome::Stay)
            }
            _ => Err(Error::InvalidState),
        }
    }

    // --- Transition helpers ---

    fn handle_link_encrypted_success<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        was_waiting_request: bool,
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<TransitionOutcome, Error> {
        debug!("[smp legacy peripheral] Link encrypted!");
        if was_waiting_request {
            pairing_data.bond_information = ops.try_enable_bonded_encryption()?;
        }
        if !was_waiting_request && pairing_data.want_bonding() {
            // Peripheral sends its keys first, then receives central's
            self.send_all_keys(pairing_data, ops)
        } else if pairing_data.peer_features.initiator_key_distribution.identity_key() {
            *self = Self::WaitingIdentitityInformation;
            Ok(TransitionOutcome::Continue)
        } else {
            Ok(TransitionOutcome::Success)
        }
    }

    /// Send all responder key distribution packets at once.
    #[inline(never)]
    fn send_all_keys<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<TransitionOutcome, Error> {
        if pairing_data.local_features.responder_key_distribution.encryption_key() {
            let mut ltk_bytes = [0u8; 16];
            embassy_crypto::rng_fill_bytes(&mut ltk_bytes);
            let long_term_key = LongTermKey::from_le_bytes(ltk_bytes);
            let mut ediv = [0u8; 2];
            embassy_crypto::rng_fill_bytes(&mut ediv);
            let ediv = u16::from_ne_bytes(ediv);
            let mut rand = [0u8; 8];
            embassy_crypto::rng_fill_bytes(&mut rand);

            let packet = make_encryption_information_packet(&long_term_key)?;
            ops.try_send_packet(packet)?;
            let packet = make_central_identification_packet(ediv, &rand)?;
            ops.try_send_packet(packet)?;

            // Update bond with our own distributed LTK (masked to negotiated key size
            // per BT Core Spec Vol 3, Part H, Section 2.4.4), EDIV, and Rand so the
            // central can use them for re-encryption.
            let (masked_ltk, _) = mask_legacy_key(long_term_key.0, pairing_data);
            let want_bonding = pairing_data.want_bonding();
            if let Some(ref mut bond) = pairing_data.bond_information {
                bond.ltk = masked_ltk;
                bond.ediv = ediv;
                bond.rand = rand;
                bond.is_bonded = want_bonding;
            }
        }
        if pairing_data.local_features.responder_key_distribution.identity_key() {
            let irk = ops.local_irk();
            send_irk_distribution(ops, &irk)?;
        }

        // After sending our keys, receive central's keys
        if pairing_data.peer_features.initiator_key_distribution.encryption_key() {
            *self = Self::ReceivingKeys { phase: 0 };
            Ok(TransitionOutcome::Continue)
        } else if pairing_data.peer_features.initiator_key_distribution.identity_key() {
            *self = Self::WaitingIdentitityInformation;
            Ok(TransitionOutcome::Continue)
        } else {
            Ok(TransitionOutcome::Success)
        }
    }

    // --- Protocol helpers ---

    #[inline(never)]
    fn handle_pairing_request<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        payload: &[u8],
        ops: &mut OPS,
        pairing_data: &mut PairingData,
    ) -> Result<(), Error> {
        if ops.find_bond().is_some() {
            if let Err(e) = ops.try_send_connection_event(ConnectionEvent::BondLost) {
                error!("[smp] Failed to send BondLost event: {:?}", e);
            }
        }

        let peer_features = PairingFeatures::decode(payload).map_err(|_| Error::Security(Reason::InvalidParameters))?;
        // Key size validation (7-16 range) is done in PairingFeatures::decode

        // Store the PairingRequest command bytes for c1
        let mut preq = [0u8; 7];
        preq[0] = u8::from(Command::PairingRequest);
        preq[1..7].copy_from_slice(payload);

        // Negotiate key distribution
        if peer_features.initiator_key_distribution.identity_key() {
            pairing_data
                .local_features
                .initiator_key_distribution
                .set_identity_key();
        }
        if peer_features.initiator_key_distribution.encryption_key() {
            pairing_data
                .local_features
                .initiator_key_distribution
                .set_encryption_key();
        }
        // Without a local IRK, decline identity key distribution instead of sending a zero IRK.
        if peer_features.responder_key_distribution.identity_key() && ops.local_irk() != [0; 16] {
            pairing_data
                .local_features
                .responder_key_distribution
                .set_identity_key();
        }
        if peer_features.responder_key_distribution.encryption_key() {
            pairing_data
                .local_features
                .responder_key_distribution
                .set_encryption_key();
        }

        pairing_data.peer_features = peer_features;
        let mut auth_req = AuthReq::new_legacy(ops.bonding_flag());
        if pairing_data.local_features.io_capabilities != IoCapabilities::NoInputNoOutput {
            auth_req = auth_req.with_mitm();
        }
        pairing_data.local_features.security_properties = auth_req;
        if ops.oob_available() {
            pairing_data.local_features.use_oob = crate::security_manager::types::UseOutOfBand::Present;
        }
        pairing_data.pairing_method =
            choose_legacy_pairing_method(pairing_data.peer_features, pairing_data.local_features);
        debug!("[smp legacy] Pairing method {:?}", pairing_data.pairing_method);

        // Send PairingResponse and store the command bytes for c1
        let mut packet = prepare_packet::<P>(Command::PairingResponse)?;
        let response = packet.payload_mut();
        pairing_data
            .local_features
            .encode(response)
            .map_err(|_| Error::InvalidValue)?;
        let mut pres = [0u8; 7];
        pres[0] = u8::from(Command::PairingResponse);
        pres[1..7].copy_from_slice(response);
        ops.try_send_packet(packet)?;

        let (step, tk) = match pairing_data.pairing_method {
            PairingMethod::OutOfBand => {
                ops.try_send_connection_event(ConnectionEvent::OobRequest)?;
                (ConfirmStep::OobData, 0)
            }
            PairingMethod::PassKeyEntry { peripheral, .. } => {
                if peripheral == PassKeyEntryAction::Display {
                    let tk = crate::security_manager::crypto::random_passkey() as u128;
                    ops.try_send_connection_event(ConnectionEvent::PassKeyDisplay(PassKey(tk as u32)))?;
                    (ConfirmStep::PairingConfirm, tk)
                } else {
                    ops.try_send_connection_event(ConnectionEvent::PassKeyInput)?;
                    (ConfirmStep::PassKeyInput, 0)
                }
            }
            PairingMethod::JustWorks => (ConfirmStep::PairingConfirm, 0),
            PairingMethod::NumericComparison => {
                // Should not happen in legacy pairing
                return Err(Error::Security(Reason::AuthenticationRequirements));
            }
        };

        *self = Self::Confirm(LegacyConfirm {
            step,
            peer_confirm: None,
            tk,
            local_nonce: 0,
            preq,
            pres,
        });
        Ok(())
    }

    #[inline(never)]
    fn send_sconfirm<P: PacketPool, OPS: PairingOps<P>>(
        ops: &mut OPS,
        pairing_data: &PairingData,
        confirm_data: &mut LegacyConfirm,
    ) -> Result<(), Error> {
        // Generate Srand
        let mut srand_bytes = [0u8; 16];
        embassy_crypto::rng_fill_bytes(&mut srand_bytes);
        confirm_data.local_nonce = u128::from_be_bytes(srand_bytes);
        if confirm_data.local_nonce == 0 {
            confirm_data.local_nonce = 1;
        }

        // Compute Sconfirm = c1(TK, Srand, preq, pres, iat, ia, rat, ra)
        let sconfirm = crypto::c1(
            confirm_data.tk,
            confirm_data.local_nonce,
            &confirm_data.preq,
            &confirm_data.pres,
            addr_type_flag(&pairing_data.peer_address),
            &addr_bytes_mso(&pairing_data.peer_address),
            addr_type_flag(&pairing_data.local_address),
            &addr_bytes_mso(&pairing_data.local_address),
        );

        let mut packet = prepare_packet(Command::PairingConfirm)?;
        packet.payload_mut().copy_from_slice(&sconfirm.to_le_bytes());
        ops.try_send_packet(packet)?;
        Ok(())
    }

    #[inline(never)]
    fn handle_pairing_random<P: PacketPool, OPS: PairingOps<P>>(
        confirm_data: &LegacyConfirm,
        payload: &[u8],
        ops: &mut OPS,
        pairing_data: &mut PairingData,
    ) -> Result<(), Error> {
        // Parse Mrand from central
        let mrand_le: [u8; 16] = payload
            .try_into()
            .map_err(|_| Error::Security(Reason::InvalidParameters))?;
        let peer_nonce = u128::from_le_bytes(mrand_le);

        // Verify: c1(TK, Mrand, preq, pres, iat, ia, rat, ra) == stored Mconfirm
        let expected_mconfirm = crypto::c1(
            confirm_data.tk,
            peer_nonce,
            &confirm_data.preq,
            &confirm_data.pres,
            addr_type_flag(&pairing_data.peer_address),
            &addr_bytes_mso(&pairing_data.peer_address),
            addr_type_flag(&pairing_data.local_address),
            &addr_bytes_mso(&pairing_data.local_address),
        );

        let peer_confirm = u128::from_le_bytes(confirm_data.peer_confirm.ok_or(Error::InvalidState)?);
        if expected_mconfirm != peer_confirm {
            error!("[smp legacy] Confirm value mismatch");
            return Err(Error::Security(Reason::ConfirmValueFailed));
        }

        // Send Srand
        let packet = make_pairing_random(&crypto::Nonce(confirm_data.local_nonce))?;
        ops.try_send_packet(packet)?;

        // Compute STK = s1(TK, Srand, Mrand) and mask to negotiated key size.
        let stk = crypto::s1(confirm_data.tk, confirm_data.local_nonce, peer_nonce);
        let (stk, negotiated_key_size) = mask_legacy_key(stk, pairing_data);

        // Enable encryption with STK (not yet bonded — real LTK comes via key distribution)
        let bond = ops.try_enable_encryption(
            &stk,
            pairing_data.pairing_method.security_level(),
            false,
            0,
            [0; 8],
            negotiated_key_size,
        )?;
        pairing_data.bond_information = Some(bond);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use embassy_time::Instant;

    use super::{ConfirmStep, LegacyConfirm, Pairing};
    use crate::security_manager::pairing::tests::{HeaplessPool, TestOps};
    use crate::security_manager::pairing::util::PairingMethod;
    use crate::security_manager::pairing::{Input, PairingData};
    use crate::security_manager::types::{Command, PairingFeatures};
    use crate::{Address, IoCapabilities};

    fn make_default_pairing_data(
        local_address: Address,
        peer_address: Address,
        local_io: IoCapabilities,
    ) -> PairingData {
        PairingData {
            local_address,
            peer_address,
            local_features: PairingFeatures {
                io_capabilities: local_io,
                ..Default::default()
            },
            pairing_method: PairingMethod::JustWorks,
            peer_features: PairingFeatures::default(),
            timeout_at: Instant::now() + crate::security_manager::constants::TIMEOUT,
            bond_information: None,
        }
    }

    #[test]
    fn just_works() {
        let mut ops: TestOps<10> = TestOps::new(0xDEAD);
        let mut pairing_data = make_default_pairing_data(
            Address::random([1, 2, 3, 4, 5, 6]),
            Address::random([7, 8, 9, 10, 11, 12]),
            IoCapabilities::NoInputNoOutput,
        );
        let mut pairing = Pairing::new();

        // Central sends PairingRequest (without SC flag)
        // AuthReq = 0x05 (MITM + Bonding, no SC)
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::PairingRequest, &[0x03, 0, 0x04, 16, 0, 0]),
                &mut pairing_data,
                &mut ops,
            )
            .unwrap();

        assert_eq!(ops.sent_packets.len(), 1);
        assert_eq!(ops.sent_packets[0].command(), Command::PairingResponse);

        // Verify it's JustWorks (NoInputNoOutput)
        assert!(matches!(
            pairing,
            Pairing::Confirm(LegacyConfirm {
                step: ConfirmStep::PairingConfirm,
                ..
            })
        ));
    }
}
