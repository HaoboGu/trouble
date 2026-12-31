use crate::codec::{Decode, Encode};
use crate::prelude::ConnectionEvent;
use crate::security_manager::crypto::{Confirm, DHKey, Nonce, PublicKey, PublicKeyX};
use crate::security_manager::pairing::util::{
    choose_pairing_method, make_confirm_packet, make_dhkey_check_packet, make_pairing_random, notify_pairing_complete,
    notify_pairing_failed, prepare_packet, send_irk_distribution, send_nonce, send_public_key,
    store_identity_address_information, store_identity_information, verify_peer_oob_confirm, PairingMethod,
    PassKeyEntryAction, TransitionOutcome,
};
use crate::security_manager::pairing::{Event, Input, PairingData, PairingOps};
use crate::security_manager::types::{AuthReq, Command, PairingFeatures, PassKey};
use crate::security_manager::Reason;
use crate::{Error, IoCapabilities, PacketPool};

/// Sub-step within LESC Phase 2 (authentication & DHKey check), where [`LescAuth`]
/// is guaranteed by the type system to exist and is mutated in place.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum AuthStep {
    // Numeric comparison
    NumericComparisonRandom,
    NumericComparisonResult,
    // Pass key entry
    PassKeyInput,
    PassKeyEntryConfirm { round: u8 },
    PassKeyEntryRandom { round: u8 },
    // OOB
    OobData,
    OobRandom,
    DHKeyEa,
}

/// Phase-specific 16-byte value buffered inside [`LescAuth`].
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum AuthBuffer {
    None,
    /// Peer's confirm value during passkey entry.
    Confirm([u8; 16]),
    /// Early `PairingDhKeyCheck` (`Ea`) received before user confirmed numeric comparison.
    EarlyDhKeyEa([u8; 16]),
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
    local_secret_rb: u128,
    peer_secret_ra: u128,
}

enum AuthOutcome {
    Stay,
    LinkEncrypted,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) enum Pairing {
    WaitingPairingRequest,
    WaitingPublicKey,
    Auth(LescAuth),
    WaitingLinkEncrypted,
    WaitingIdentitityInformation,
    WaitingIdentitityAddressInformation,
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
            Self::WaitingIdentitityInformation | Self::WaitingIdentitityAddressInformation | Self::Success
        )
    }

    pub(crate) fn initiate<P: PacketPool, OPS: PairingOps<P>>(
        pairing_data: &PairingData,
        ops: &mut OPS,
        user_initiated: bool,
    ) -> Result<Self, Error> {
        let ret = Self::new();
        {
            let mut security_request = prepare_packet(Command::SecurityRequest)?;
            let payload = security_request.payload_mut();
            let mut auth_req = AuthReq::new(ops.bonding_flag());
            let mut request_mitm = pairing_data.local_features.io_capabilities != IoCapabilities::NoInputNoOutput;
            if !user_initiated {
                if let Some(bond) = ops.find_bond() {
                    request_mitm = bond.security_level == crate::connection::SecurityLevel::EncryptedAuthenticated;
                }
            }
            if request_mitm {
                auth_req = auth_req.with_mitm();
            }
            payload[0] = auth_req.into();
            ops.try_send_packet(security_request)?;
        }
        Ok(ret)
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
                warn!("[smp peripheral] Peer sent PairingFailed: {:?}", reason);
                return Err(Error::Security(reason));
            }
            _ => {}
        }

        if let Self::Auth(auth) = self {
            match Self::transition_auth(auth, input, pairing_data, ops)? {
                AuthOutcome::Stay => return Ok(TransitionOutcome::Continue),
                AuthOutcome::LinkEncrypted => {
                    *self = Self::WaitingLinkEncrypted;
                    return Ok(TransitionOutcome::Continue);
                }
            }
        }

        match (&*self, input) {
            (Self::WaitingPairingRequest, Input::Command(Command::PairingRequest, payload)) => {
                Self::handle_pairing_request_command(payload, pairing_data, ops)?;
                *self = Self::WaitingPublicKey;
                Ok(TransitionOutcome::Continue)
            }
            (Self::WaitingPublicKey, Input::Command(Command::PairingPublicKey, payload)) => {
                self.handle_public_key_and_choose_method(payload, pairing_data, ops)?;
                Ok(TransitionOutcome::Continue)
            }
            (Self::WaitingPairingRequest, Input::Event(Event::LinkEncryptedResult(res))) => {
                self.handle_link_encrypted(true, *res, pairing_data, ops)
            }
            (Self::WaitingLinkEncrypted, Input::Event(Event::LinkEncryptedResult(res))) => {
                self.handle_link_encrypted(false, *res, pairing_data, ops)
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
            (_, Input::Event(Event::PassKeyConfirm | Event::PassKeyCancel | Event::PassKeyInput(_))) => {
                Ok(TransitionOutcome::Continue)
            }
            _ => Err(Error::InvalidState),
        }
    }

    fn transition_auth<P: PacketPool, OPS: PairingOps<P>>(
        auth: &mut LescAuth,
        input: &Input<'_>,
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<AuthOutcome, Error> {
        match (auth.step, input) {
            (AuthStep::NumericComparisonRandom, Input::Command(Command::PairingRandom, payload)) => {
                Self::handle_numeric_compare_random_and_confirm(auth, payload, pairing_data, ops)?;
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::NumericComparisonResult, Input::Command(Command::PairingDhKeyCheck, payload))
                if matches!(auth.buffer, AuthBuffer::None) =>
            {
                let ea: [u8; size_of::<u128>()] = (*payload).try_into().map_err(|_| Error::InvalidValue)?;
                auth.buffer = AuthBuffer::EarlyDhKeyEa(ea);
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::PassKeyInput, Input::Command(Command::PairingConfirm, payload)) => {
                let confirm: [u8; size_of::<u128>()] = (*payload).try_into().map_err(|_| Error::InvalidValue)?;
                auth.buffer = AuthBuffer::EarlyPassKeyConfirm(confirm);
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::PassKeyEntryConfirm { round }, Input::Command(Command::PairingConfirm, payload)) => {
                Self::handle_pass_key_confirm(auth, round, payload, ops)?;
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::PassKeyEntryRandom { round }, Input::Command(Command::PairingRandom, payload)) => {
                Self::handle_pass_key_random(auth, round, payload, ops)?;
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::OobRandom, Input::Command(Command::PairingRandom, payload)) => {
                // Receive Na from central
                auth.peer_nonce = Nonce(u128::from_le_bytes(
                    (*payload).try_into().map_err(|_| Error::InvalidValue)?,
                ));
                // Generate and send Nb
                auth.local_nonce = Nonce::new();
                send_nonce(ops, &auth.local_nonce)?;
                auth.step = AuthStep::DHKeyEa;
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::DHKeyEa, Input::Command(Command::PairingDhKeyCheck, payload)) => {
                Self::handle_dhkey_ea(auth, payload, ops, pairing_data)?;
                Ok(AuthOutcome::LinkEncrypted)
            }
            (AuthStep::OobData, Input::Event(Event::OobDataReceived { local, peer })) => {
                Self::handle_oob_data_received(auth, local, peer, pairing_data)?;
                Ok(AuthOutcome::Stay)
            }
            (AuthStep::NumericComparisonResult, Input::Event(Event::PassKeyConfirm)) => match auth.buffer {
                AuthBuffer::EarlyDhKeyEa(ea) => {
                    Self::handle_dhkey_ea(auth, &ea, ops, pairing_data)?;
                    Ok(AuthOutcome::LinkEncrypted)
                }
                _ => {
                    auth.step = AuthStep::DHKeyEa;
                    Ok(AuthOutcome::Stay)
                }
            },
            (AuthStep::NumericComparisonResult, Input::Event(Event::PassKeyCancel)) => {
                Err(Error::Security(Reason::NumericComparisonFailed))
            }
            (AuthStep::PassKeyInput, Input::Event(Event::PassKeyInput(passkey))) => {
                auth.local_secret_rb = *passkey as u128;
                auth.peer_secret_ra = auth.local_secret_rb;
                if let AuthBuffer::EarlyPassKeyConfirm(payload) = auth.buffer {
                    Self::handle_pass_key_confirm(auth, 0, &payload, ops)?;
                } else {
                    auth.step = AuthStep::PassKeyEntryConfirm { round: 0 };
                }
                Ok(AuthOutcome::Stay)
            }
            (_, Input::Event(Event::PassKeyConfirm | Event::PassKeyCancel | Event::PassKeyInput(_))) => {
                Ok(AuthOutcome::Stay)
            }
            _ => Err(Error::InvalidState),
        }
    }

    // --- Transition helpers ---

    #[inline(never)]
    fn handle_pairing_request_command<P: PacketPool, OPS: PairingOps<P>>(
        payload: &[u8],
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        if ops.find_bond().is_some() {
            if let Err(e) = ops.try_send_connection_event(ConnectionEvent::BondLost) {
                error!("[smp] Failed to send BondLost event: {:?}", e);
            }
        }
        Self::handle_pairing_request(payload, ops, pairing_data)?;
        Self::send_pairing_response(ops, pairing_data)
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

        send_public_key(ops)?;

        *self = Self::Auth(LescAuth {
            step: AuthStep::NumericComparisonRandom,
            buffer: AuthBuffer::None,
            peer_public_key_x: *peer_public_key.x(),
            dh_key,
            local_nonce: Nonce(0),
            peer_nonce: Nonce(0),
            local_secret_rb: 0,
            peer_secret_ra: 0,
        });

        if let Self::Auth(auth) = self {
            match pairing_data.pairing_method {
                PairingMethod::OutOfBand => {
                    ops.try_send_connection_event(crate::prelude::ConnectionEvent::OobRequest)?;
                    auth.step = AuthStep::OobData;
                }
                PairingMethod::PassKeyEntry { peripheral, .. } => {
                    if peripheral == PassKeyEntryAction::Display {
                        // Use configured passkey if available, otherwise generate a random one
                        let passkey = ops
                            .passkey()
                            .unwrap_or_else(crate::security_manager::crypto::random_passkey);
                        auth.local_secret_rb = passkey as u128;
                        auth.peer_secret_ra = auth.local_secret_rb;
                        ops.try_send_connection_event(ConnectionEvent::PassKeyDisplay(PassKey(passkey)))?;
                        auth.step = AuthStep::PassKeyEntryConfirm { round: 0 };
                    } else {
                        ops.try_send_connection_event(ConnectionEvent::PassKeyInput)?;
                        auth.step = AuthStep::PassKeyInput;
                    }
                }
                _ => {
                    // Numeric comparison / Just Works: send confirm
                    Self::send_numeric_compare_confirm(auth, ops)?;
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn handle_numeric_compare_random_and_confirm<P: PacketPool, OPS: PairingOps<P>>(
        auth: &mut LescAuth,
        payload: &[u8],
        pairing_data: &PairingData,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        auth.peer_nonce = Nonce(u128::from_le_bytes(
            payload
                .try_into()
                .map_err(|_| Error::Security(Reason::InvalidParameters))?,
        ));
        send_nonce(ops, &auth.local_nonce)?;

        let vb = auth
            .peer_nonce
            .g2(&auth.peer_public_key_x, ops.public_key().x(), &auth.local_nonce);

        if pairing_data.pairing_method == PairingMethod::JustWorks {
            debug!("[smp] Just works pairing with compare {}", vb.0);
            auth.step = AuthStep::DHKeyEa;
        } else {
            debug!("[smp] Numeric comparison pairing with compare {}", vb.0);
            ops.try_send_connection_event(ConnectionEvent::PassKeyConfirm(PassKey(vb.0)))?;
            auth.step = AuthStep::NumericComparisonResult;
        }
        Ok(())
    }

    #[inline(never)]
    fn handle_link_encrypted<P: PacketPool, OPS: PairingOps<P>>(
        &mut self,
        was_waiting_request: bool,
        res: bool,
        pairing_data: &mut PairingData,
        ops: &mut OPS,
    ) -> Result<TransitionOutcome, Error> {
        if res {
            debug!("Link encrypted!");
            if was_waiting_request {
                pairing_data.bond_information = ops.try_enable_bonded_encryption()?;
            }

            // Send our keys first (responder distributes first in LESC)
            if pairing_data.local_features.responder_key_distribution.identity_key() {
                let irk = ops.local_irk();
                send_irk_distribution(ops, &irk)?;
            }

            if pairing_data.peer_features.initiator_key_distribution.identity_key() {
                *self = Self::WaitingIdentitityInformation;
                Ok(TransitionOutcome::Continue)
            } else {
                Ok(TransitionOutcome::Success)
            }
        } else {
            error!("Failed to enable encryption!");
            Err(Error::Security(Reason::KeyRejected))
        }
    }

    #[inline(never)]
    fn handle_oob_data_received(
        auth: &mut LescAuth,
        local: &super::OobData,
        peer: &super::OobData,
        pairing_data: &PairingData,
    ) -> Result<(), Error> {
        verify_peer_oob_confirm(peer, &auth.peer_public_key_x)?;

        // Peripheral: rb = local random, ra = peer's (central's) random.
        // Per spec 2.3.5.6.4: if the peer (central) did not receive our OOB data
        // (peer's OOB flag = NotPresent), rb must be 0 so both sides agree.
        auth.local_secret_rb = if matches!(
            pairing_data.peer_features.use_oob,
            crate::security_manager::types::UseOutOfBand::Present
        ) {
            u128::from_le_bytes(local.random)
        } else {
            0
        };
        auth.peer_secret_ra = u128::from_le_bytes(peer.random);
        auth.step = AuthStep::OobRandom;
        Ok(())
    }

    // --- Protocol helpers ---

    fn handle_pairing_request<P: PacketPool, OPS: PairingOps<P>>(
        payload: &[u8],
        ops: &mut OPS,
        pairing_data: &mut PairingData,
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

        if peer_features.initiator_key_distribution.identity_key() {
            pairing_data
                .local_features
                .initiator_key_distribution
                .set_identity_key();
        }

        // Without a local IRK, decline identity key distribution instead of sending a zero IRK.
        if peer_features.responder_key_distribution.identity_key() && ops.local_irk() != [0; 16] {
            pairing_data
                .local_features
                .responder_key_distribution
                .set_identity_key();
        }

        pairing_data.peer_features = peer_features;
        let mut auth_req = AuthReq::new(ops.bonding_flag());
        if pairing_data.local_features.io_capabilities != IoCapabilities::NoInputNoOutput {
            auth_req = auth_req.with_mitm();
        }
        pairing_data.local_features.security_properties = auth_req;
        if ops.oob_available() {
            pairing_data.local_features.use_oob = crate::security_manager::types::UseOutOfBand::Present;
        }
        pairing_data.pairing_method = choose_pairing_method(pairing_data.peer_features, pairing_data.local_features);
        debug!("[smp] Pairing method {:?}", pairing_data.pairing_method);
        Ok(())
    }

    fn send_pairing_response<P: PacketPool, OPS: PairingOps<P>>(
        ops: &mut OPS,
        pairing_data: &mut PairingData,
    ) -> Result<(), Error> {
        let mut packet = prepare_packet::<P>(Command::PairingResponse)?;

        let response = packet.payload_mut();
        pairing_data
            .local_features
            .encode(response)
            .map_err(|_| Error::InvalidValue)?;

        match ops.try_send_packet(packet) {
            Ok(_) => (),
            Err(error) => {
                error!("[smp] Failed to respond to request {:?}", error);
                return Err(error);
            }
        }

        Ok(())
    }

    /// Send numeric comparison confirm (peripheral sends first in LESC).
    #[inline(never)]
    fn send_numeric_compare_confirm<P: PacketPool, OPS: PairingOps<P>>(
        auth: &mut LescAuth,
        ops: &mut OPS,
    ) -> Result<(), Error> {
        auth.local_nonce = Nonce::new();
        let confirm = auth.local_nonce.f4(ops.public_key().x(), &auth.peer_public_key_x, 0);
        let packet = make_confirm_packet(&confirm)?;
        if let Err(error) = ops.try_send_packet(packet) {
            error!("[smp] Failed to send confirm {:?}", error);
            return Err(error);
        }
        Ok(())
    }

    #[inline(never)]
    fn handle_dhkey_ea<P: PacketPool, OPS: PairingOps<P>>(
        auth: &LescAuth,
        payload: &[u8],
        ops: &mut OPS,
        pairing_data: &mut PairingData,
    ) -> Result<(), Error> {
        // Compute LTK and MAC key using f5
        let (mac_key, ltk) = auth.dh_key.f5(
            auth.peer_nonce,
            auth.local_nonce,
            pairing_data.peer_address,
            pairing_data.local_address,
        );

        // Verify Ea from central
        let expected_ea = mac_key
            .f6(
                auth.peer_nonce,
                auth.local_nonce,
                auth.local_secret_rb,
                pairing_data.peer_features.as_io_cap(),
                pairing_data.peer_address,
                pairing_data.local_address,
            )
            .0
            .to_le_bytes();

        if expected_ea != payload {
            return Err(Error::Security(Reason::DHKeyCheckFailed));
        }

        // Send Eb to central
        let eb = mac_key.f6(
            auth.local_nonce,
            auth.peer_nonce,
            auth.peer_secret_ra,
            pairing_data.local_features.as_io_cap(),
            pairing_data.local_address,
            pairing_data.peer_address,
        );
        let check = make_dhkey_check_packet(&eb)?;
        ops.try_send_packet(check)?;

        // Enable encryption
        let bond = ops.try_enable_encryption(
            &ltk,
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

    #[inline(never)]
    fn handle_pass_key_confirm<P: PacketPool, OPS: PairingOps<P>>(
        auth: &mut LescAuth,
        round: u8,
        payload: &[u8],
        ops: &mut OPS,
    ) -> Result<(), Error> {
        let confirm: [u8; 16] = payload
            .try_into()
            .map_err(|_| Error::Security(Reason::InvalidParameters))?;
        auth.buffer = AuthBuffer::Confirm(confirm);
        auth.local_nonce = Nonce::new();
        let z = 0x80 | ((auth.local_secret_rb & (1 << round)) >> round);
        let confirm_to_send = auth
            .local_nonce
            .f4(ops.public_key().x(), &auth.peer_public_key_x, z as u8);
        let packet = make_confirm_packet(&confirm_to_send)?;
        ops.try_send_packet(packet)?;
        auth.step = AuthStep::PassKeyEntryRandom { round };
        Ok(())
    }

    #[inline(never)]
    fn handle_pass_key_random<P: PacketPool, OPS: PairingOps<P>>(
        auth: &mut LescAuth,
        round: u8,
        payload: &[u8],
        ops: &mut OPS,
    ) -> Result<(), Error> {
        auth.peer_nonce = Nonce(u128::from_le_bytes(
            payload
                .try_into()
                .map_err(|_| Error::Security(Reason::InvalidParameters))?,
        ));
        let round_u128 = round as u128;
        let z = 0x80 | ((auth.local_secret_rb & (1 << round_u128)) >> round_u128);
        let expected_confirm = auth
            .peer_nonce
            .f4(&auth.peer_public_key_x, ops.public_key().x(), z as u8);

        let stored_confirm = match auth.buffer {
            AuthBuffer::Confirm(bytes) => Confirm(u128::from_le_bytes(bytes)),
            _ => return Err(Error::InvalidState),
        };
        if stored_confirm != expected_confirm {
            error!(
                "Confirm and computed confirm mismatch: {:?} != {:?}",
                stored_confirm.0, expected_confirm.0
            );
            Err(Error::Security(Reason::ConfirmValueFailed))
        } else {
            let nonce_packet = make_pairing_random(&auth.local_nonce)?;
            ops.try_send_packet(nonce_packet)?;
            if round == 19 {
                auth.step = AuthStep::DHKeyEa;
            } else {
                auth.step = AuthStep::PassKeyEntryConfirm { round: round + 1 };
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use bt_hci::param::{AddrKind, BdAddr};

    use super::Pairing;
    use crate::prelude::{ConnectionEvent, SecurityLevel};
    use crate::security_manager::crypto::{Nonce, PublicKey, SecretKey};
    use crate::security_manager::pairing::tests::{HeaplessPool, TestOps};
    use crate::security_manager::pairing::util::make_public_key_packet;
    use crate::security_manager::pairing::{Event, Input, PairingData};
    use crate::security_manager::types::{Command, PairingFeatures};
    use crate::{Address, IoCapabilities};

    fn make_default_pairing_data(
        local_address: Address,
        peer_address: Address,
        local_io: IoCapabilities,
    ) -> PairingData {
        use embassy_time::Instant;

        use crate::security_manager::pairing::util::PairingMethod;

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
        let mut pairing_ops: TestOps<10> = TestOps::new(0xDEAD);
        let mut pairing_data = make_default_pairing_data(
            Address::random([1, 2, 3, 4, 5, 6]),
            Address::random([7, 8, 9, 10, 11, 12]),
            IoCapabilities::NoInputNoOutput,
        );
        let mut pairing = Pairing::new();
        // Central sends pairing request, expects pairing response from peripheral
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::PairingRequest, &[0x03, 0, 0x08, 16, 0, 0]),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();
        {
            let sent_packets = &pairing_ops.sent_packets;
            assert_eq!(
                pairing_data.peer_features,
                PairingFeatures {
                    io_capabilities: IoCapabilities::NoInputNoOutput,
                    security_properties: 8.into(),
                    ..Default::default()
                }
            );
            assert_eq!(sent_packets.len(), 1);
            let pairing_response = &sent_packets[0];
            assert_eq!(pairing_response.command, Command::PairingResponse);
            assert_eq!(pairing_response.payload(), &[0x03, 0, 8, 16, 0, 0]);
            assert_eq!(
                pairing_data.local_features,
                PairingFeatures {
                    io_capabilities: IoCapabilities::NoInputNoOutput,
                    security_properties: 8.into(),
                    ..Default::default()
                }
            );
        }
        // Pairing method expected to be just works (numeric comparison)
        // Central sends public key, expects peripheral public key followed by peripheral confirm
        let secret_key = SecretKey::new();
        let central_public_key = secret_key.public_key();
        let packet = make_public_key_packet::<HeaplessPool>(&central_public_key).unwrap();
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::PairingPublicKey, packet.payload()),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();

        let (peripheral_public_key, confirm) = {
            let sent_packets = &pairing_ops.sent_packets;
            assert_eq!(sent_packets.len(), 3);

            // Verify public key was sent
            assert_eq!(sent_packets[1].command, Command::PairingPublicKey);
            let peripheral_public_key = PublicKey::from_bytes(sent_packets[1].payload());

            assert_eq!(sent_packets[2].command, Command::PairingConfirm);
            let confirm: [u8; 16] = sent_packets[2].payload().try_into().unwrap();
            (peripheral_public_key, confirm)
        };

        // Central sends Nonce, expects Nonce
        let na = Nonce(u128::from_le_bytes([
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        ]));
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::PairingRandom, &na.0.to_le_bytes()),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();

        let nb = {
            let sent_packets = &pairing_ops.sent_packets;
            assert_eq!(sent_packets.len(), 4);
            assert_eq!(sent_packets[3].command, Command::PairingRandom);
            assert_eq!(pairing_ops.encryptions.len(), 0);
            Nonce(u128::from_le_bytes(sent_packets[3].payload().try_into().unwrap()))
        };

        // The peripheral confirm must verify against its nonce
        assert_eq!(
            confirm,
            nb.f4(peripheral_public_key.x(), central_public_key.x(), 0)
                .0
                .to_le_bytes()
        );

        // Central computes the DH key and sends its check value Ea, expects Eb
        let dh_key = secret_key.dh_key(peripheral_public_key, &central_public_key).unwrap();
        let central_address = pairing_data.peer_address;
        let peripheral_address = pairing_data.local_address;
        let (mac_key, ltk) = dh_key.f5(na, nb, central_address, peripheral_address);
        let ea = mac_key.f6(
            na,
            nb,
            0,
            pairing_data.peer_features.as_io_cap(),
            central_address,
            peripheral_address,
        );
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::PairingDhKeyCheck, &ea.0.to_le_bytes()),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();

        {
            let sent_packets = &pairing_ops.sent_packets;
            assert_eq!(sent_packets.len(), 5);
            assert_eq!(sent_packets[4].command, Command::PairingDhKeyCheck);
            let eb = mac_key.f6(
                nb,
                na,
                0,
                pairing_data.local_features.as_io_cap(),
                peripheral_address,
                central_address,
            );
            assert_eq!(sent_packets[4].payload(), eb.0.to_le_bytes());
            assert_eq!(pairing_ops.encryptions.len(), 1);
            assert_eq!(pairing_ops.encryptions[0], ltk);
        }
    }

    #[test]
    fn just_works_with_irk_distribution() {
        let mut pairing_ops: TestOps<10> = {
            let mut ops = TestOps::new(0xDEAD);
            ops.bondable = true;
            ops
        };
        let mut pairing_data = make_default_pairing_data(
            Address::random([1, 2, 3, 4, 5, 6]),
            Address::random([7, 8, 9, 10, 11, 12]),
            IoCapabilities::NoInputNoOutput,
        );
        let mut pairing = Pairing::new();

        // Central sends pairing request with identity_key bit set, expects pairing response from peripheral
        let pairing_request = [
            0x03, // IO Capabilities
            0x00, // OOB data flag
            0x09, // Auth Req(Secure Connection + Bonding)
            16,   // Maximum Encryption Key Size
            0x02, // Initiator Key Distribution(identity_key = true)
            0x00, // Responder Key Distribution
        ];

        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::PairingRequest, &pairing_request),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();

        {
            let sent_packets = &pairing_ops.sent_packets;

            assert!(pairing_data.local_features.initiator_key_distribution.identity_key());
            assert!(pairing_data.peer_features.initiator_key_distribution.identity_key());

            assert_eq!(sent_packets.len(), 1);
            assert_eq!(sent_packets[0].command, Command::PairingResponse);
            let response_payload = sent_packets[0].payload();
            // Check AuthReq and identity key bit in response
            assert_eq!(response_payload[2] & 0x09, 0x09);
            assert_eq!(response_payload[4] & 0x02, 0x02);
        }

        // Central sends public key, expects peripheral public key followed by peripheral confirm
        let secret_key = SecretKey::new();
        let central_public_key = secret_key.public_key();
        let packet = make_public_key_packet::<HeaplessPool>(&central_public_key).unwrap();
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::PairingPublicKey, packet.payload()),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();
        let peripheral_public_key = PublicKey::from_bytes(pairing_ops.sent_packets[1].payload());

        // Central sends Nonce, expects Nonce
        let na = Nonce(u128::from_le_bytes([
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        ]));
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::PairingRandom, &na.0.to_le_bytes()),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();
        let nb = Nonce(u128::from_le_bytes(
            pairing_ops.sent_packets[3].payload().try_into().unwrap(),
        ));

        // Central sends DHKey Check, expects encrypted link
        let dh_key = secret_key.dh_key(peripheral_public_key, &central_public_key).unwrap();
        let central_address = pairing_data.peer_address;
        let peripheral_address = pairing_data.local_address;
        let (mac_key, _ltk) = dh_key.f5(na, nb, central_address, peripheral_address);
        let ea = mac_key.f6(
            na,
            nb,
            0,
            pairing_data.peer_features.as_io_cap(),
            central_address,
            peripheral_address,
        );
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::PairingDhKeyCheck, &ea.0.to_le_bytes()),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();

        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Event(Event::LinkEncryptedResult(true)),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();

        // Waiting identity information check
        assert!(pairing.is_encrypted());

        // Central sends identity information(IRK)
        let irk_data: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
        ];
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::IdentityInformation, &irk_data),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();

        // Central sends identity address information
        let addr_data: [u8; 7] = [
            0x00, // Public address type
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, // Address
        ];
        pairing
            .handle_input::<HeaplessPool, _>(
                &Input::Command(Command::IdentityAddressInformation, &addr_data),
                &mut pairing_data,
                &mut pairing_ops,
            )
            .unwrap();

        // The step should be `Success` after `IdentityAddressInformation` command
        assert!(pairing.result().is_some());

        // Verify identity and address
        {
            let bond = pairing_data.bond_information.as_ref().unwrap();

            assert!(bond.identity.irk.is_some());
            let stored_irk = bond.identity.irk.unwrap();
            assert_eq!(stored_irk.0.get(), u128::from_le_bytes(irk_data));

            assert_eq!(
                bond.identity.addr.addr,
                BdAddr::new([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC])
            );
            assert_eq!(pairing_data.peer_address.kind, AddrKind::PUBLIC);
            assert_eq!(
                pairing_data.peer_address.addr,
                BdAddr::new([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC])
            );
        }

        // Verify completeness
        assert_eq!(pairing_ops.connection_events.len(), 1);
        match &pairing_ops.connection_events[0] {
            ConnectionEvent::PairingComplete { security_level, bond } => {
                assert_eq!(*security_level, SecurityLevel::Encrypted);
                assert!(bond.is_some());
                let bond_info = bond.as_ref().unwrap();
                assert!(bond_info.identity.irk.is_some());
                assert_eq!(bond_info.identity.irk.unwrap().0.get(), u128::from_le_bytes(irk_data));
            }
            _ => panic!("Unexpected connection event"),
        }
    }
}
