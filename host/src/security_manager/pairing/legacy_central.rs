use crate::codec::Decode;
use crate::connection::ConnectionEvent;
use crate::security_manager::pairing::util::{
    addr_bytes_mso, addr_type_flag, choose_legacy_pairing_method, make_central_identification_packet,
    make_encryption_information_packet, make_pairing_random, mask_legacy_key, notify_pairing_complete,
    notify_pairing_failed, prepare_packet, send_irk_distribution, store_identity_address_information,
    store_identity_information, PairingMethod, PassKeyEntryAction, TransitionOutcome,
};
use crate::security_manager::pairing::{Event, Input, PairingData, PairingOps};
use crate::security_manager::types::{Command, PairingFeatures, PassKey};
use crate::security_manager::{crypto, Reason};
use crate::{Error, LongTermKey, PacketPool};

/// Sub-step within the legacy confirm/random exchange phase.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum ConfirmStep {
    PairingResponse,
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
    /// Stored Sconfirm (or early `PairingConfirm` received before passkey input).
    peer_confirm: Option<[u8; 16]>,
    /// TK: 0 for JustWorks, passkey value for PassKey Entry, OOB random for OOB.
    tk: u128,
    /// Central's random (Mrand).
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
    Confirm(LegacyConfirm),
    WaitingLinkEncrypted,
    WaitingIdentitityInformation,
    WaitingIdentitityAddressInformation,
    ReceivingKeys { phase: u8, received_ltk: LongTermKey },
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

    /// Create a legacy central state machine from an already-sent PairingRequest.
    /// The LESC central already sent the PairingRequest before discovering the peer doesn't support SC.
    pub(crate) fn from_lesc_switch(preq: [u8; 7]) -> Self {
        Self::Confirm(LegacyConfirm {
            step: ConfirmStep::PairingResponse,
            peer_confirm: None,
            tk: 0,
            local_nonce: 0,
            preq,
            pres: [0; 7],
        })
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
                warn!("[smp legacy central] Peer sent PairingFailed: {:?}", reason);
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
            (Self::ReceivingKeys { phase: 0, .. }, Input::Command(Command::EncryptionInformation, payload)) => {
                let ltk = LongTermKey::from_le_bytes((*payload).try_into().map_err(|_| Error::InvalidValue)?);
                trace!("[smp legacy central] Received LTK from peripheral");
                *self = Self::ReceivingKeys {
                    phase: 1,
                    received_ltk: ltk,
                };
                Ok(TransitionOutcome::Continue)
            }
            (
                &Self::ReceivingKeys { phase: 1, received_ltk },
                Input::Command(Command::CentralIdentification, payload),
            ) => self.handle_central_identification(payload, pairing_data, received_ltk, ops),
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
                if pairing_data.want_bonding() {
                    Self::send_all_keys(pairing_data, ops)?;
                }
                Ok(TransitionOutcome::Success)
            }
            (Self::WaitingLinkEncrypted, Input::Event(Event::LinkEncryptedResult(true))) => {
                debug!("[smp legacy central] Link encrypted!");
                if pairing_data.want_bonding() {
                    // Receive keys from peripheral first, then send ours
                    if pairing_data.peer_features.responder_key_distribution.encryption_key() {
                        *self = Self::ReceivingKeys {
                            phase: 0,
                            received_ltk: LongTermKey(0),
                        };
                        Ok(TransitionOutcome::Continue)
                    } else if pairing_data.peer_features.responder_key_distribution.identity_key() {
                        *self = Self::WaitingIdentitityInformation;
                        Ok(TransitionOutcome::Continue)
                    } else {
                        Self::send_all_keys(pairing_data, ops)?;
                        Ok(TransitionOutcome::Success)
                    }
                } else {
                    Ok(TransitionOutcome::Success)
                }
            }
            (Self::WaitingLinkEncrypted, Input::Event(Event::LinkEncryptedResult(false))) => {
                error!("[smp legacy central] Link encryption failed!");
                Err(Error::Security(Reason::ConfirmValueFailed))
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
            (ConfirmStep::PairingResponse, Input::Command(Command::PairingResponse, payload)) => {
                Self::handle_pairing_response(confirm, payload, ops, pairing_data)?;
                Ok(ConfirmOutcome::Stay)
            }
            (ConfirmStep::OobData, Input::Event(Event::OobDataReceived { local, .. })) => {
                confirm.tk = u128::from_le_bytes(local.random);
                confirm.local_nonce = 0;
                Self::send_mconfirm(ops, pairing_data, confirm)?;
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
                Self::send_mrand(ops, confirm)?;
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
                Self::send_mconfirm(ops, pairing_data, confirm)?;
                if confirm.peer_confirm.is_some() {
                    Self::send_mrand(ops, confirm)?;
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

    /// Send all initiator key distribution packets at once.
    #[inline(never)]
    fn send_all_keys<P: PacketPool, OPS: PairingOps<P>>(
        pairing_data: &PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        // Use peer_features (from PairingResponse) to determine which keys the responder
        // agreed for the initiator to distribute.
        if pairing_data.peer_features.initiator_key_distribution.encryption_key() {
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
        }
        if pairing_data.peer_features.initiator_key_distribution.identity_key() {
            let irk = ops.local_irk();
            send_irk_distribution(ops, &irk)?;
        }
        Ok(())
    }

    // --- Protocol helpers ---

    #[inline(never)]
    fn handle_pairing_response<P: PacketPool, OPS: PairingOps<P>>(
        confirm_data: &mut LegacyConfirm,
        payload: &[u8],
        ops: &mut OPS,
        pairing_data: &mut PairingData,
    ) -> Result<(), Error> {
        let peer_features = PairingFeatures::decode(payload).map_err(|_| Error::Security(Reason::InvalidParameters))?;

        // Store the PairingResponse command bytes for c1
        confirm_data.pres[0] = u8::from(Command::PairingResponse);
        confirm_data.pres[1..7].copy_from_slice(payload);

        pairing_data.peer_features = peer_features;
        pairing_data.pairing_method =
            choose_legacy_pairing_method(pairing_data.local_features, pairing_data.peer_features);
        debug!("[smp legacy central] Pairing method {:?}", pairing_data.pairing_method);

        match pairing_data.pairing_method {
            PairingMethod::OutOfBand => {
                ops.try_send_connection_event(ConnectionEvent::OobRequest)?;
                confirm_data.step = ConfirmStep::OobData;
            }
            PairingMethod::PassKeyEntry { central, .. } => {
                if central == PassKeyEntryAction::Display {
                    let tk = crate::security_manager::crypto::random_passkey() as u128;
                    ops.try_send_connection_event(ConnectionEvent::PassKeyDisplay(PassKey(tk as u32)))?;
                    confirm_data.tk = tk;
                    confirm_data.local_nonce = 0;
                    Self::send_mconfirm(ops, pairing_data, confirm_data)?;
                    confirm_data.step = ConfirmStep::PairingConfirm;
                } else {
                    ops.try_send_connection_event(ConnectionEvent::PassKeyInput)?;
                    confirm_data.step = ConfirmStep::PassKeyInput;
                }
            }
            PairingMethod::JustWorks => {
                confirm_data.tk = 0;
                confirm_data.local_nonce = 0;
                Self::send_mconfirm(ops, pairing_data, confirm_data)?;
                confirm_data.step = ConfirmStep::PairingConfirm;
            }
            PairingMethod::NumericComparison => {
                // Should not happen in legacy pairing
                return Err(Error::Security(Reason::AuthenticationRequirements));
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn send_mconfirm<P: PacketPool, OPS: PairingOps<P>>(
        ops: &mut OPS,
        pairing_data: &PairingData,
        confirm_data: &mut LegacyConfirm,
    ) -> Result<(), Error> {
        let mut mrand_bytes = [0u8; 16];
        embassy_crypto::rng_fill_bytes(&mut mrand_bytes);
        confirm_data.local_nonce = u128::from_be_bytes(mrand_bytes);
        if confirm_data.local_nonce == 0 {
            confirm_data.local_nonce = 1;
        }

        let mconfirm = crypto::c1(
            confirm_data.tk,
            confirm_data.local_nonce,
            &confirm_data.preq,
            &confirm_data.pres,
            addr_type_flag(&pairing_data.local_address),
            &addr_bytes_mso(&pairing_data.local_address),
            addr_type_flag(&pairing_data.peer_address),
            &addr_bytes_mso(&pairing_data.peer_address),
        );

        let mut packet = prepare_packet(Command::PairingConfirm)?;
        packet.payload_mut().copy_from_slice(&mconfirm.to_le_bytes());
        ops.try_send_packet(packet)?;
        Ok(())
    }

    fn send_mrand<P: PacketPool, OPS: PairingOps<P>>(ops: &mut OPS, confirm_data: &LegacyConfirm) -> Result<(), Error> {
        let packet = make_pairing_random(&crypto::Nonce(confirm_data.local_nonce))?;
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
        let srand_le: [u8; 16] = payload
            .try_into()
            .map_err(|_| Error::Security(Reason::InvalidParameters))?;
        let peer_nonce = u128::from_le_bytes(srand_le);

        let expected_sconfirm = crypto::c1(
            confirm_data.tk,
            peer_nonce,
            &confirm_data.preq,
            &confirm_data.pres,
            addr_type_flag(&pairing_data.local_address),
            &addr_bytes_mso(&pairing_data.local_address),
            addr_type_flag(&pairing_data.peer_address),
            &addr_bytes_mso(&pairing_data.peer_address),
        );

        let peer_confirm = u128::from_le_bytes(confirm_data.peer_confirm.ok_or(Error::InvalidState)?);
        if expected_sconfirm != peer_confirm {
            error!("[smp legacy central] Confirm value mismatch");
            return Err(Error::Security(Reason::ConfirmValueFailed));
        }

        let stk = crypto::s1(confirm_data.tk, peer_nonce, confirm_data.local_nonce);
        let (stk, negotiated_key_size) = mask_legacy_key(stk, pairing_data);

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

    #[inline(never)]
    fn handle_central_identification<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        payload: &[u8],
        pairing_data: &mut PairingData,
        received_ltk: LongTermKey,
        ops: &mut OPS,
    ) -> Result<TransitionOutcome, Error> {
        if payload.len() < 10 {
            return Err(Error::Security(Reason::InvalidParameters));
        }
        let ediv = u16::from_le_bytes(payload[0..2].try_into().unwrap());
        let mut rand = [0u8; 8];
        rand.copy_from_slice(&payload[2..10]);

        // Update bond with the peripheral's distributed keys
        let (masked_ltk, _) = mask_legacy_key(received_ltk.0, pairing_data);
        let want_bonding = pairing_data.want_bonding();
        if let Some(ref mut bond) = pairing_data.bond_information {
            bond.ltk = masked_ltk;
            bond.ediv = ediv;
            bond.rand = rand;
            bond.is_bonded = want_bonding;
        }

        trace!("[smp legacy central] Received EDIV/Rand from peripheral");
        if pairing_data.peer_features.responder_key_distribution.identity_key() {
            *self = Self::WaitingIdentitityInformation;
            Ok(TransitionOutcome::Continue)
        } else {
            Self::send_all_keys(pairing_data, ops)?;
            Ok(TransitionOutcome::Success)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ConfirmStep, LegacyConfirm, Pairing};
    use crate::codec::Encode;
    use crate::security_manager::types::{AuthReq, BondingFlag, Command, PairingFeatures};
    use crate::{Address, IoCapabilities};

    #[test]
    fn from_lesc_switch() {
        let central = Address::random([0xff, 2, 2, 3, 4, 5]);
        let peripheral = Address::random([0xff, 1, 2, 3, 4, 5]);

        let local_features = PairingFeatures {
            io_capabilities: IoCapabilities::NoInputNoOutput,
            security_properties: AuthReq::new_legacy(BondingFlag::NoBonding),
            ..Default::default()
        };
        let mut preq = [0u8; 7];
        preq[0] = u8::from(Command::PairingRequest);
        local_features.encode(&mut preq[1..]).unwrap();

        let pairing = Pairing::from_lesc_switch(preq);
        assert!(matches!(
            pairing,
            Pairing::Confirm(LegacyConfirm {
                step: ConfirmStep::PairingResponse,
                ..
            })
        ));
    }
}
