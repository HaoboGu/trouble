use crate::codec::{Decode, Encode};
use crate::connection::{ConnectionEvent, SecurityLevel};
use crate::security_manager::crypto::{Confirm, DHKey, MacKey, Nonce, PublicKey, PublicKeyX};
use crate::security_manager::pairing::util::{
    choose_pairing_method, make_confirm_packet, make_dhkey_check_packet, notify_pairing_complete,
    notify_pairing_failed, prepare_packet, send_irk_distribution, send_nonce, send_public_key,
    store_identity_address_information, store_identity_information, verify_peer_oob_confirm, PairingMethod,
    PassKeyEntryAction, TransitionOutcome,
};
use crate::security_manager::pairing::{Event, Input, PairingData, PairingOps};
use crate::security_manager::types::{AuthReq, BondingFlag, Command, PairingFeatures, UseOutOfBand};
use crate::security_manager::{PassKey, Reason};
use crate::{Error, IoCapabilities, LongTermKey, PacketPool};

/// Sub-step within LESC Phase 2 (authentication), where [`LescAuth`] is guaranteed
/// by the type system to exist and is mutated in place.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum AuthStep {
    // Numeric comparison
    NumericComparisonConfirm,
    NumericComparisonRandom,
    NumericComparisonResult,
    // Pass key entry
    PassKeyInput,
    PassKeyEntryConfirm { round: u8 },
    PassKeyEntryRandom { round: u8 },
    // OOB
    OobData,
    OobRandom,
}

/// Phase-specific 16-byte value buffered inside [`LescAuth`].
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum AuthBuffer {
    None,
    /// Peer's confirm value during numeric comparison / passkey entry.
    Confirm([u8; 16]),
    /// Early `PairingConfirm` received before user entered the passkey.
    EarlyPassKeyConfirm([u8; 16]),
}

/// EC key and comparison phase data owned strictly by [`Pairing::Auth`].
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct LescAuth {
    step: AuthStep,
    buffer: AuthBuffer,
    peer_public_key_x: PublicKeyX,
    dh_key: DHKey,
    local_nonce: Nonce,
    peer_nonce: Nonce,
    local_secret_ra: u128,
    peer_secret_rb: u128,
}

/// Data carried through the DH key check phase.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct DhKeyCheckData {
    mac_key: MacKey,
    ltk: LongTermKey,
    local_nonce: Nonce,
    peer_nonce: Nonce,
    local_secret_ra: u128,
}

enum AuthOutcome {
    Stay,
    SendDhKeyEa,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) enum Pairing {
    Idle,
    WaitingPairingResponse,
    WaitingPublicKey,
    Auth(LescAuth),
    WaitingDHKeyEb(DhKeyCheckData),
    WaitingLinkEncrypted,
    WaitingBondedLinkEncryption { user_initiated: bool },
    WaitingIdentitityInformation,
    WaitingIdentitityAddressInformation,
    BondLost,
    Success,
    Error(Error),
}

impl Pairing {
    pub fn result(&self) -> Option<Result<(), Error>> {
        match self {
            Self::Success => Some(Ok(())),
            Self::BondLost => Some(Err(Error::Security(Reason::KeyRejected))),
            Self::Error(e) => Some(Err(e.clone())),
            _ => None,
        }
    }

    pub(crate) fn mark_timeout(&mut self) {
        if matches!(self, Self::Idle | Self::BondLost | Self::Success | Self::Error(_)) {
            return;
        }
        *self = Self::Error(Error::Timeout);
    }

    pub(crate) fn new_idle() -> Pairing {
        Self::Idle
    }

    fn send_pairing_request<P: PacketPool, OPS: PairingOps<P>>(
        pairing_data: &PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        let mut packet = prepare_packet::<P>(Command::PairingRequest)?;
        pairing_data
            .local_features
            .encode(packet.payload_mut())
            .map_err(|_| Error::InvalidValue)?;
        ops.try_send_packet(packet)?;
        Ok(())
    }

    pub(crate) fn initiate<P: PacketPool, OPS: PairingOps<P>>(
        pairing_data: &mut PairingData,
        ops: &mut OPS,
        user_initiated: bool,
    ) -> Result<Pairing, Error> {
        let mut auth_req = AuthReq::new(ops.bonding_flag());
        if pairing_data.local_features.io_capabilities != IoCapabilities::NoInputNoOutput {
            auth_req = auth_req.with_mitm();
        }
        pairing_data.local_features.security_properties = auth_req;
        if ops.oob_available() {
            pairing_data.local_features.use_oob = crate::security_manager::types::UseOutOfBand::Present;
        }
        if matches!(ops.bonding_flag(), BondingFlag::Bonding) {
            pairing_data
                .local_features
                .initiator_key_distribution
                .set_encryption_key();
            pairing_data
                .local_features
                .responder_key_distribution
                .set_encryption_key();
            pairing_data
                .local_features
                .initiator_key_distribution
                .set_identity_key();
            pairing_data
                .local_features
                .responder_key_distribution
                .set_identity_key();
        }
        if let Some(bond) = ops.try_enable_bonded_encryption()? {
            pairing_data.bond_information = Some(bond);
            Ok(Self::WaitingBondedLinkEncryption { user_initiated })
        } else {
            Self::send_pairing_request(pairing_data, ops)?;
            Ok(Self::WaitingPairingResponse)
        }
    }

    pub(crate) fn is_waiting_bonded_encryption(&self) -> bool {
        matches!(self, Self::WaitingBondedLinkEncryption { .. })
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        matches!(
            self,
            Self::WaitingIdentitityInformation | Self::WaitingIdentitityAddressInformation | Self::Success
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
                warn!("[smp central] Peer sent PairingFailed: {:?}", reason);
                return Err(Error::Security(reason));
            }
            _ => {}
        }

        if let Self::Auth(auth) = self {
            match Self::transition_auth(auth, input, pairing_data, ops)? {
                AuthOutcome::Stay => return Ok(TransitionOutcome::Continue),
                AuthOutcome::SendDhKeyEa => {
                    self.send_dhkey_ea_and_transition(ops, pairing_data)?;
                    return Ok(TransitionOutcome::Continue);
                }
            }
        }

        match (&*self, input) {
            // --- Phase 1: security request, pairing response, public key ---
            (Self::Idle, Input::Command(Command::SecurityRequest, payload)) => {
                self.handle_security_request(payload, pairing_data, ops)?;
                Ok(TransitionOutcome::Continue)
            }
            (Self::WaitingPairingResponse, Input::Command(Command::SecurityRequest, _)) => {
                // SM test spec SM/CEN/PIS/BV-03-C: ignore security requests while waiting for pairing response
                Ok(TransitionOutcome::Continue)
            }
            (Self::WaitingPairingResponse, Input::Command(Command::PairingResponse, payload)) => {
                Self::handle_pairing_response_and_send_key(payload, pairing_data, ops)?;
                *self = Self::WaitingPublicKey;
                Ok(TransitionOutcome::Continue)
            }
            (Self::WaitingPublicKey, Input::Command(Command::PairingPublicKey, payload)) => {
                self.handle_public_key_and_choose_method(payload, pairing_data, ops)?;
                Ok(TransitionOutcome::Continue)
            }

            // --- Phase 2b: DHKey check Eb ---
            (Self::WaitingDHKeyEb(check_data), Input::Command(Command::PairingDhKeyCheck, payload)) => {
                Self::handle_dhkey_eb(payload, ops, pairing_data, check_data)?;
                *self = Self::WaitingLinkEncrypted;
                Ok(TransitionOutcome::Continue)
            }

            // --- Phase 3: link encryption & identity key distribution ---
            (Self::WaitingLinkEncrypted, Input::Event(Event::LinkEncryptedResult(true))) => {
                debug!("Link encrypted!");
                if pairing_data.peer_features.responder_key_distribution.identity_key() {
                    *self = Self::WaitingIdentitityInformation;
                    Ok(TransitionOutcome::Continue)
                } else {
                    Self::send_initiator_keys(pairing_data, ops)
                }
            }
            (Self::WaitingLinkEncrypted, Input::Event(Event::LinkEncryptedResult(false))) => {
                error!("Link encryption failed!");
                Err(Error::Security(Reason::KeyRejected))
            }
            (Self::WaitingBondedLinkEncryption { .. }, Input::Event(Event::LinkEncryptedResult(true))) => {
                debug!("Link encrypted using bonded key!");
                Ok(TransitionOutcome::Success)
            }
            (
                &Self::WaitingBondedLinkEncryption { user_initiated },
                Input::Event(Event::LinkEncryptedResult(false)),
            ) => {
                self.handle_bonded_encryption_failed(user_initiated, pairing_data, ops)?;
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
                // Now send initiator's keys (initiator distributes second per BLE spec)
                Self::send_initiator_keys(pairing_data, ops)
            }
            (_, Input::Event(Event::PassKeyConfirm | Event::PassKeyCancel)) => Ok(TransitionOutcome::Continue),
            _ => Err(Error::InvalidState),
        }
    }

    fn transition_auth<P: PacketPool, OPS: PairingOps<P>>(
        auth: &mut LescAuth,
        input: &Input<'_>,
        pairing_data: &PairingData,
        ops: &mut OPS,
    ) -> Result<AuthOutcome, Error> {
        match (auth.step, input) {
            (AuthStep::NumericComparisonConfirm, Input::Command(Command::PairingConfirm, payload)) => {
                let confirm: [u8; 16] = (*payload).try_into().map_err(|_| Error::InvalidValue)?;
                auth.buffer = AuthBuffer::Confirm(confirm);
                auth.local_nonce = Nonce::new();
                send_nonce(ops, &auth.local_nonce)?;
                auth.step = AuthStep::NumericComparisonRandom;
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::NumericComparisonRandom, Input::Command(Command::PairingRandom, payload)) => {
                Self::handle_numeric_compare_random(auth, payload, pairing_data, ops)
            }
            (AuthStep::PassKeyInput, Input::Command(Command::PairingConfirm, payload)) => {
                let confirm_bytes: [u8; size_of::<u128>()] = (*payload).try_into().map_err(|_| Error::InvalidValue)?;
                auth.buffer = AuthBuffer::EarlyPassKeyConfirm(confirm_bytes);
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::PassKeyEntryConfirm { round }, Input::Command(Command::PairingConfirm, payload)) => {
                let confirm: [u8; 16] = (*payload).try_into().map_err(|_| Error::InvalidValue)?;
                auth.buffer = AuthBuffer::Confirm(confirm);
                send_nonce(ops, &auth.local_nonce)?;
                auth.step = AuthStep::PassKeyEntryRandom { round };
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::PassKeyEntryRandom { round }, Input::Command(Command::PairingRandom, payload)) => {
                Self::handle_pass_key_entry_random(auth, payload, round, ops)
            }
            (AuthStep::OobRandom, Input::Command(Command::PairingRandom, payload)) => {
                auth.peer_nonce = Nonce(u128::from_le_bytes(
                    (*payload).try_into().map_err(|_| Error::InvalidValue)?,
                ));
                Ok(AuthOutcome::SendDhKeyEa)
            }
            (AuthStep::OobData, Input::Event(Event::OobDataReceived { local, peer })) => {
                Self::handle_oob_data_received(auth, local, peer, pairing_data, ops)?;
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::NumericComparisonResult, Input::Event(Event::PassKeyConfirm)) => Ok(AuthOutcome::SendDhKeyEa),
            (AuthStep::NumericComparisonResult, Input::Event(Event::PassKeyCancel)) => {
                Err(Error::Security(Reason::NumericComparisonFailed))
            }
            (AuthStep::PassKeyInput, Input::Event(Event::PassKeyInput(passkey))) => {
                auth.local_secret_ra = *passkey as u128;
                auth.peer_secret_rb = auth.local_secret_ra;
                Self::send_pass_key_confirm(0, auth, ops)?;
                if let AuthBuffer::EarlyPassKeyConfirm(confirm) = auth.buffer {
                    auth.buffer = AuthBuffer::Confirm(confirm);
                    send_nonce(ops, &auth.local_nonce)?;
                    auth.step = AuthStep::PassKeyEntryRandom { round: 0 };
                } else {
                    auth.step = AuthStep::PassKeyEntryConfirm { round: 0 };
                }
                Ok(AuthOutcome::Stay)
            }
            (_, Input::Event(Event::PassKeyConfirm | Event::PassKeyCancel)) => Ok(AuthOutcome::Stay),
            _ => Err(Error::InvalidState),
        }
    }

    // --- Transition helpers ---

    #[inline(never)]
    fn handle_security_request<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        payload: &[u8],
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        let peer_auth_req = AuthReq::from(payload[0]);
        let peer_requests_mitm = peer_auth_req.man_in_the_middle();

        let mut auth_req = AuthReq::new(ops.bonding_flag());
        if pairing_data.local_features.io_capabilities != IoCapabilities::NoInputNoOutput {
            auth_req = auth_req.with_mitm();
        }
        pairing_data.local_features.security_properties = auth_req;
        if ops.oob_available() {
            pairing_data.local_features.use_oob = crate::security_manager::types::UseOutOfBand::Present;
        }
        if matches!(ops.bonding_flag(), BondingFlag::Bonding) {
            pairing_data
                .local_features
                .initiator_key_distribution
                .set_encryption_key();
            pairing_data
                .local_features
                .responder_key_distribution
                .set_encryption_key();
            // Always request the peer's IRK so we can resolve their RPAs
            pairing_data
                .local_features
                .initiator_key_distribution
                .set_identity_key();
            pairing_data
                .local_features
                .responder_key_distribution
                .set_identity_key();
        }

        // Per Core Spec Vol 3, Part H, Section 3.6.7: if the existing bond
        // meets the peer's security requirements, re-encrypt with it;
        // otherwise initiate new pairing.
        let bond = ops.find_bond();
        let bond_sufficient = bond
            .as_ref()
            .is_some_and(|b| !peer_requests_mitm || b.security_level == SecurityLevel::EncryptedAuthenticated);
        if bond_sufficient {
            // Encryption with this bond already failed on this connection, so it can't
            // be used again. Core Spec Vol 3, Part H, Section 2.4.6: if encryption can't
            // be initiated, respond with Pairing Failed, reason Pairing Not Supported.
            let Some(bond) = ops.try_enable_bonded_encryption()? else {
                warn!("[smp central] Bond was rejected on this connection, rejecting security request");
                return Err(Error::Security(Reason::PairingNotSupported));
            };
            pairing_data.bond_information = Some(bond);
            *self = Self::WaitingBondedLinkEncryption { user_initiated: false };
        } else {
            Self::send_pairing_request(pairing_data, ops)?;
            *self = Self::WaitingPairingResponse;
        }
        Ok(())
    }

    #[inline(never)]
    fn handle_pairing_response_and_send_key<P: PacketPool, OPS: PairingOps<P>>(
        payload: &[u8],
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        let peer_features = PairingFeatures::decode(payload).map_err(|_| Error::Security(Reason::InvalidParameters))?;

        #[cfg(not(feature = "legacy-pairing"))]
        if !peer_features.security_properties.secure_connection() {
            return Err(Error::Security(Reason::AuthenticationRequirements));
        }

        if peer_features.maximum_encryption_key_size < crate::security_manager::constants::ENCRYPTION_KEY_SIZE_128_BITS
        {
            return Err(Error::Security(Reason::EncryptionKeySize));
        }

        pairing_data.peer_features = peer_features;
        pairing_data.pairing_method = choose_pairing_method(pairing_data.local_features, pairing_data.peer_features);
        debug!("[smp] Pairing method {:?}", pairing_data.pairing_method);

        send_public_key(ops)
    }

    #[inline(never)]
    fn handle_public_key_and_choose_method<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        payload: &[u8],
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        let peer_public_key = PublicKey::from_bytes(payload);
        let dh_key = ops
            .secret_key()
            .dh_key(peer_public_key, ops.public_key())
            .ok_or(Error::Security(Reason::DHKeyCheckFailed))?;

        *self = Self::Auth(LescAuth {
            step: AuthStep::NumericComparisonConfirm,
            buffer: AuthBuffer::None,
            peer_public_key_x: *peer_public_key.x(),
            dh_key,
            local_nonce: Nonce(0),
            peer_nonce: Nonce(0),
            local_secret_ra: 0,
            peer_secret_rb: 0,
        });

        if let Self::Auth(auth) = self {
            match pairing_data.pairing_method {
                PairingMethod::OutOfBand => {
                    ops.try_send_connection_event(ConnectionEvent::OobRequest)?;
                    auth.step = AuthStep::OobData;
                }
                PairingMethod::PassKeyEntry { central, .. } => {
                    if central == PassKeyEntryAction::Display {
                        auth.local_secret_ra = crate::security_manager::crypto::random_passkey() as u128;
                        auth.peer_secret_rb = auth.local_secret_ra;
                        ops.try_send_connection_event(ConnectionEvent::PassKeyDisplay(PassKey(
                            auth.local_secret_ra as u32,
                        )))?;
                        Self::send_pass_key_confirm(0, auth, ops)?;
                        auth.step = AuthStep::PassKeyEntryConfirm { round: 0 };
                    } else {
                        ops.try_send_connection_event(ConnectionEvent::PassKeyInput)?;
                        auth.step = AuthStep::PassKeyInput;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn handle_pass_key_entry_random<P: PacketPool, OPS: PairingOps<P>>(
        auth: &mut LescAuth,
        payload: &[u8],
        round: u8,
        ops: &mut OPS,
    ) -> Result<AuthOutcome, Error> {
        let peer_nonce = Nonce(u128::from_le_bytes(
            payload.try_into().map_err(|_| Error::InvalidValue)?,
        ));
        let rai = 0x80u8 | (((auth.local_secret_ra & (1 << round as u128)) >> (round as u128)) as u8);
        let cbi = peer_nonce.f4(&auth.peer_public_key_x, ops.public_key().x(), rai);
        let stored_confirm = match auth.buffer {
            AuthBuffer::Confirm(bytes) => Confirm(u128::from_le_bytes(bytes)),
            _ => return Err(Error::InvalidState),
        };
        if cbi != stored_confirm {
            return Err(Error::Security(Reason::ConfirmValueFailed));
        }
        auth.peer_nonce = peer_nonce;
        if round == 19 {
            Ok(AuthOutcome::SendDhKeyEa)
        } else {
            Self::send_pass_key_confirm(round + 1, auth, ops)?;
            auth.step = AuthStep::PassKeyEntryConfirm { round: round + 1 };
            Ok(AuthOutcome::Stay)
        }
    }

    #[inline(never)]
    fn handle_bonded_encryption_failed<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        user_initiated: bool,
        pairing_data: &PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        if let Err(e) = ops.try_send_connection_event(ConnectionEvent::BondLost) {
            error!("[smp] Failed to send BondLost event: {:?}", e);
        }
        if user_initiated {
            warn!("Link encryption with bonded key failed, initiating fresh pairing");
            Self::send_pairing_request(pairing_data, ops)?;
            *self = Self::WaitingPairingResponse;
        } else {
            error!("Link encryption with bonded key failed!");
            *self = Self::BondLost;
        }
        Ok(())
    }

    #[inline(never)]
    fn handle_oob_data_received<P: PacketPool, OPS: PairingOps<P>>(
        auth: &mut LescAuth,
        local: &super::OobData,
        peer: &super::OobData,
        pairing_data: &PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        verify_peer_oob_confirm(peer, &auth.peer_public_key_x)?;

        // ra = central's own OOB random, rb = peripheral's OOB random.
        // Per spec 2.3.5.6.4: if the peer (peripheral) did not receive our OOB data
        // (peer's OOB flag = NotPresent), ra must be 0 so both sides agree.
        auth.local_secret_ra = if matches!(pairing_data.peer_features.use_oob, UseOutOfBand::Present) {
            u128::from_le_bytes(local.random)
        } else {
            0
        };
        auth.peer_secret_rb = u128::from_le_bytes(peer.random);

        // Generate and send Na
        auth.local_nonce = Nonce::new();
        send_nonce(ops, &auth.local_nonce)?;
        auth.step = AuthStep::OobRandom;
        Ok(())
    }

    #[inline(never)]
    fn handle_numeric_compare_random<P: PacketPool, OPS: PairingOps<P>>(
        auth: &mut LescAuth,
        payload: &[u8],
        pairing_data: &PairingData,
        ops: &mut OPS,
    ) -> Result<AuthOutcome, Error> {
        let peer_nonce = Nonce(u128::from_le_bytes(
            payload.try_into().map_err(|_| Error::InvalidValue)?,
        ));
        let expected_cb = peer_nonce.f4(&auth.peer_public_key_x, ops.public_key().x(), 0);
        let stored_confirm = match auth.buffer {
            AuthBuffer::Confirm(bytes) => Confirm(u128::from_le_bytes(bytes)),
            _ => return Err(Error::InvalidState),
        };
        if stored_confirm != expected_cb {
            return Err(Error::Security(Reason::NumericComparisonFailed));
        }
        auth.peer_nonce = peer_nonce;
        let va = auth
            .local_nonce
            .g2(ops.public_key().x(), &auth.peer_public_key_x, &auth.peer_nonce);

        if pairing_data.pairing_method == PairingMethod::JustWorks {
            debug!("[smp] Just works pairing with compare {}", va.0);
            Ok(AuthOutcome::SendDhKeyEa)
        } else {
            debug!("[smp] Numeric comparison pairing with compare {}", va.0);
            ops.try_send_connection_event(ConnectionEvent::PassKeyConfirm(PassKey(va.0)))?;
            auth.step = AuthStep::NumericComparisonResult;
            Ok(AuthOutcome::Stay)
        }
    }

    /// Compute f5/f6, send DHKey check Ea, and transition to WaitingDHKeyEb.
    #[inline(never)]
    fn send_dhkey_ea_and_transition<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        ops: &mut OPS,
        pairing_data: &PairingData,
    ) -> Result<(), Error> {
        let Self::Auth(auth) = self else {
            return Err(Error::InvalidState);
        };
        let (mac_key, ltk) = auth.dh_key.f5(
            auth.local_nonce,
            auth.peer_nonce,
            pairing_data.local_address,
            pairing_data.peer_address,
        );

        let ea = mac_key.f6(
            auth.local_nonce,
            auth.peer_nonce,
            auth.peer_secret_rb,
            pairing_data.local_features.as_io_cap(),
            pairing_data.local_address,
            pairing_data.peer_address,
        );

        let check = make_dhkey_check_packet(&ea)?;
        ops.try_send_packet(check)?;

        let check_data = DhKeyCheckData {
            mac_key,
            ltk,
            local_nonce: auth.local_nonce,
            peer_nonce: auth.peer_nonce,
            local_secret_ra: auth.local_secret_ra,
        };
        *self = Self::WaitingDHKeyEb(check_data);
        Ok(())
    }

    #[inline(never)]
    fn handle_dhkey_eb<P: PacketPool, OPS: PairingOps<P>>(
        payload: &[u8],
        ops: &mut OPS,
        pairing_data: &mut PairingData,
        check_data: &DhKeyCheckData,
    ) -> Result<(), Error> {
        let expected_eb = check_data
            .mac_key
            .f6(
                check_data.peer_nonce,
                check_data.local_nonce,
                check_data.local_secret_ra,
                pairing_data.peer_features.as_io_cap(),
                pairing_data.peer_address,
                pairing_data.local_address,
            )
            .0
            .to_le_bytes();
        if payload != expected_eb {
            return Err(Error::Security(Reason::DHKeyCheckFailed));
        }

        let bond = ops.try_enable_encryption(
            &check_data.ltk,
            pairing_data.pairing_method.security_level(),
            pairing_data.want_bonding(),
            #[cfg(feature = "legacy-pairing")]
            0,
            #[cfg(feature = "legacy-pairing")]
            [0; 8],
            #[cfg(feature = "legacy-pairing")]
            16,
        )?;
        pairing_data.bond_information = Some(bond);
        Ok(())
    }

    /// Send a passkey entry confirm for the given round.
    #[inline(never)]
    fn send_pass_key_confirm<P: PacketPool, OPS: PairingOps<P>>(
        round: u8,
        auth: &mut LescAuth,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        auth.local_nonce = Nonce::new();
        let rai = 0x80u8 | (((auth.local_secret_ra & (1 << round as u128)) >> (round as u128)) as u8);
        let cai = auth.local_nonce.f4(ops.public_key().x(), &auth.peer_public_key_x, rai);
        let confirm = make_confirm_packet(&cai)?;
        ops.try_send_packet(confirm)?;
        Ok(())
    }

    /// Send initiator's identity keys if negotiated.
    fn send_initiator_keys<P: PacketPool, OPS: PairingOps<P>>(
        pairing_data: &PairingData,
        ops: &mut OPS,
    ) -> Result<TransitionOutcome, Error> {
        // Use peer_features (from PairingResponse) to determine which keys the responder
        // agreed for the initiator to distribute.
        if pairing_data.peer_features.initiator_key_distribution.identity_key() {
            // Always distribute our identity address so the peer can direct advertisements
            // to us. Use the real IRK if we have one, otherwise send a zero IRK (which tells
            // the peer we don't use RPAs but still provides our identity address).
            let irk = ops.local_irk();
            send_irk_distribution(ops, &irk)?;
        }
        Ok(TransitionOutcome::Success)
    }
}
