pub mod link;
pub mod resource;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey, SIGNATURE_LENGTH};
use getrandom::SysRng;
use rand_core::{CryptoRng, UnwrapErr};
use x25519_dalek::{PublicKey, StaticSecret};

use core::{fmt, marker::PhantomData};

use crate::{
    error::RnsError,
    hash::{AddressHash, Hash},
    identity::{EmptyIdentity, HashIdentity, Identity, PrivateIdentity, PUBLIC_KEY_LENGTH},
    packet::{
        self, ContextFlag, DestinationType, Header, HeaderType, IfacFlag, Packet, PacketContext,
        PacketDataBuffer, PacketType, PropagationType, ENCRYPTED_PACKET_MDU,
        RETICULUM_AES_BLOCK_SIZE, RETICULUM_EC_PUBLIC_KEY_SIZE, RETICULUM_TOKEN_OVERHEAD,
    },
};
use sha2::Digest;

//***************************************************************************//

pub trait Direction {}

pub struct Input;
pub struct Output;

impl Direction for Input {}
impl Direction for Output {}

//***************************************************************************//

pub trait Type {
    fn destination_type() -> DestinationType;
}

pub struct Single;
pub struct Plain;
pub struct Group;

impl Type for Single {
    fn destination_type() -> DestinationType {
        DestinationType::Single
    }
}

impl Type for Plain {
    fn destination_type() -> DestinationType {
        DestinationType::Plain
    }
}

impl Type for Group {
    fn destination_type() -> DestinationType {
        DestinationType::Group
    }
}

pub const NAME_HASH_LENGTH: usize = 10;
pub const RAND_HASH_LENGTH: usize = 10;
pub const MIN_ANNOUNCE_DATA_LENGTH: usize =
    PUBLIC_KEY_LENGTH * 2 + NAME_HASH_LENGTH + RAND_HASH_LENGTH + SIGNATURE_LENGTH;

/// RNS 1.6+ appends an announce stamp extension payload to announce app_data:
/// `[EXTPAYLOADMARKER, ext_flags, stamp[14], cost_lo, cost_hi]`.
const ANNOUNCE_EXT_HEADER_LENGTH: usize = 2;
const ANNOUNCE_EXT_STAMP_LENGTH: usize = 14;
const ANNOUNCE_EXT_COST_LENGTH: usize = 2;
const ANNOUNCE_EXT_PAYLOAD_LENGTH: usize =
    ANNOUNCE_EXT_HEADER_LENGTH + ANNOUNCE_EXT_STAMP_LENGTH + ANNOUNCE_EXT_COST_LENGTH;
/// Marker byte prefixed to the announce stamp extension payload. RNS never
/// uses `0xC1` at msgpack object boundaries.
const ANNOUNCE_EXT_PAYLOAD_MARKER: u8 = 0xC1;
/// Maximum link-request cost representable in the extension trailer
const ANNOUNCE_EXT_MAX_COST_FP: u32 = 100 << 8;

/// Remove the RNS 1.6+ announce stamp extension payload from validated
/// announce app_data, if present and well-formed.
///
/// Newer Reticulum nodes append an 18-byte trailer to announce app_data when
/// announce stamps are enabled. The trailer is covered by the announce
/// signature, so it must remain part of `app_data` during signature
/// verification and only be stripped afterwards, matching the reference
/// `Identity.validate_announce()`. Proof-of-work validation of the stamp is
/// not implemented yet; only trailers matching the reference's `known_format`
/// checks are removed here.
fn strip_announce_ext_payload(app_data: &[u8]) -> &[u8] {
    let Some(payload_start) = app_data.len().checked_sub(ANNOUNCE_EXT_PAYLOAD_LENGTH) else {
        return app_data;
    };

    let payload = &app_data[payload_start..];
    if payload[0] != ANNOUNCE_EXT_PAYLOAD_MARKER {
        return app_data;
    }

    // The high bit of the final byte marks an unknown extended format.
    let cost_anchor = payload[ANNOUNCE_EXT_PAYLOAD_LENGTH - 1];
    if cost_anchor & 0x80 != 0 {
        return app_data;
    }

    let cost_fp =
        (u32::from(cost_anchor) << 8) | u32::from(payload[ANNOUNCE_EXT_PAYLOAD_LENGTH - 2]);
    if cost_fp > ANNOUNCE_EXT_MAX_COST_FP {
        return app_data;
    }

    &app_data[..payload_start]
}

#[derive(Copy, Clone)]
pub struct DestinationName {
    pub hash: Hash,
}

impl DestinationName {
    pub fn new(app_name: &str, aspects: &str) -> Self {
        let mut hasher = Hash::generator();
        hasher = hasher.chain_update(app_name.as_bytes());
        if !aspects.is_empty() {
            hasher = hasher.chain_update(".".as_bytes());
            hasher = hasher.chain_update(aspects.as_bytes());
        }

        let hash = Hash::new(hasher.finalize().into());

        Self { hash }
    }

    pub fn new_from_hash_slice(hash_slice: &[u8]) -> Self {
        let mut hash = [0u8; 32];
        hash[..hash_slice.len()].copy_from_slice(hash_slice);

        Self {
            hash: Hash::new(hash),
        }
    }

    pub fn as_name_hash_slice(&self) -> &[u8] {
        &self.hash.as_slice()[..NAME_HASH_LENGTH]
    }
}

#[derive(Copy, Clone)]
pub struct DestinationDesc {
    pub identity: Identity,
    pub address_hash: AddressHash,
    pub name: DestinationName,
    pub ratchet_public_key: Option<[u8; PUBLIC_KEY_LENGTH]>,
}

impl fmt::Display for DestinationDesc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.address_hash)?;

        Ok(())
    }
}

pub type DestinationAnnounce = Packet;

impl DestinationAnnounce {
    pub fn validate(packet: &Packet) -> Result<(SingleOutputDestination, &[u8]), RnsError> {
        if packet.header.packet_type != PacketType::Announce {
            return Err(RnsError::PacketError);
        }

        if packet.header.destination_type != DestinationType::Single {
            return Err(RnsError::PacketError);
        }

        let announce_data = packet.data.as_slice();

        if announce_data.len() < MIN_ANNOUNCE_DATA_LENGTH {
            return Err(RnsError::OutOfMemory);
        }

        let mut offset = 0usize;

        let public_key = {
            let mut key_data = [0u8; PUBLIC_KEY_LENGTH];
            key_data.copy_from_slice(&announce_data[offset..(offset + PUBLIC_KEY_LENGTH)]);
            offset += PUBLIC_KEY_LENGTH;
            PublicKey::from(key_data)
        };

        let verifying_key = {
            let mut key_data = [0u8; PUBLIC_KEY_LENGTH];
            key_data.copy_from_slice(&announce_data[offset..(offset + PUBLIC_KEY_LENGTH)]);
            offset += PUBLIC_KEY_LENGTH;

            VerifyingKey::from_bytes(&key_data).map_err(|_| RnsError::CryptoError)?
        };

        let identity = Identity::new(public_key, verifying_key);

        let name_hash = &announce_data[offset..(offset + NAME_HASH_LENGTH)];
        offset += NAME_HASH_LENGTH;
        let rand_hash = &announce_data[offset..(offset + RAND_HASH_LENGTH)];
        offset += RAND_HASH_LENGTH;

        let ratchet = if packet.header.context_flag == ContextFlag::Set {
            if announce_data.len() < MIN_ANNOUNCE_DATA_LENGTH + PUBLIC_KEY_LENGTH {
                return Err(RnsError::OutOfMemory);
            }

            let ratchet = &announce_data[offset..(offset + PUBLIC_KEY_LENGTH)];
            offset += PUBLIC_KEY_LENGTH;
            ratchet
        } else {
            &[]
        };

        let signature = &announce_data[offset..(offset + SIGNATURE_LENGTH)];
        offset += SIGNATURE_LENGTH;
        let app_data = &announce_data[offset..];

        let destination = &packet.destination;
        let expected_destination = AddressHash::new_from_hash(&Hash::new(
            Hash::generator()
                .chain_update(name_hash)
                .chain_update(identity.address_hash.as_slice())
                .finalize()
                .into(),
        ));

        if *destination != expected_destination {
            return Err(RnsError::IncorrectHash);
        }

        // Keeping signed data on stack is only option for now.
        // Verification function doesn't support prehashed message.
        let signed_data = PacketDataBuffer::new()
            .chain_write(destination.as_slice())
            .chain_write(public_key.as_bytes())
            .chain_write(verifying_key.as_bytes())
            .chain_write(name_hash)
            .chain_write(rand_hash)
            .chain_write(ratchet)
            .chain_write(app_data)
            .finalize();

        let signature = Signature::from_slice(signature).map_err(|_| RnsError::CryptoError)?;

        identity.verify(signed_data.as_slice(), &signature)?;

        let mut destination =
            SingleOutputDestination::new(identity, DestinationName::new_from_hash_slice(name_hash));
        if !ratchet.is_empty() {
            destination.desc.ratchet_public_key =
                Some(ratchet.try_into().map_err(|_| RnsError::PacketError)?);
        }

        Ok((destination, strip_announce_ext_payload(app_data)))
    }
}

pub struct Destination<I: HashIdentity, D: Direction, T: Type> {
    pub direction: PhantomData<D>,
    pub r#type: PhantomData<T>,
    pub identity: I,
    pub desc: DestinationDesc,
    accept_link_requests: bool,
    prove_packets: bool,
    ratchet_secret: Option<StaticSecret>,
    /// App data to include in announces when the caller passes none.
    ///
    /// Mirrors the reference implementation's `Destination.default_app_data`:
    /// `announce()`/`path_response()` fall back to this when `app_data` is
    /// `None`. That fallback is what makes a path response carry the same
    /// information as a full announce — see `set_default_app_data`.
    default_app_data: Option<Vec<u8>>,
}

impl<I: HashIdentity, D: Direction, T: Type> Destination<I, D, T> {
    pub fn destination_type(&self) -> packet::DestinationType {
        <T as Type>::destination_type()
    }
}

pub enum DestinationHandleStatus {
    None,
    LinkProof,
}

impl Destination<PrivateIdentity, Input, Single> {
    fn build_announce_packet_data(
        &self,
        rand_hash: &[u8],
        app_data: Option<&[u8]>,
    ) -> Result<PacketDataBuffer, RnsError> {
        let mut packet_data = PacketDataBuffer::new();
        let pub_key = self.identity.as_identity().public_key_bytes();
        let verifying_key = self.identity.as_identity().verifying_key_bytes();

        // Resolve once: the app data is written both inside the signed region
        // and onto the wire afterwards, so the two must not be able to disagree
        // (a signature computed over data that is then omitted is invalid).
        let app_data = app_data.or(self.default_app_data.as_deref());

        packet_data
            .chain_write(self.desc.address_hash.as_slice())
            .chain_write(pub_key)
            .chain_write(verifying_key)
            .chain_write(self.desc.name.as_name_hash_slice())
            .chain_write(rand_hash);

        if let Some(ratchet_key) = self.desc.ratchet_public_key {
            packet_data.chain_write(&ratchet_key);
        }

        if let Some(data) = app_data {
            packet_data.write(data);
        }

        let signature = self.identity.sign(packet_data.as_slice());

        packet_data.reset();

        packet_data
            .chain_write(pub_key)
            .chain_write(verifying_key)
            .chain_write(self.desc.name.as_name_hash_slice())
            .chain_write(rand_hash);

        if let Some(ratchet_key) = self.desc.ratchet_public_key {
            packet_data.chain_write(&ratchet_key);
        }

        packet_data.chain_write(&signature.to_bytes());

        if let Some(data) = app_data {
            packet_data.write(data);
        }

        Ok(packet_data)
    }

    fn build_announce_rand_hash<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        timestamp_secs: u64,
    ) -> [u8; RAND_HASH_LENGTH] {
        let rand_hash = Hash::new_from_rand(rng);
        let timestamp = timestamp_secs.to_be_bytes();
        let rand_hash = [
            &rand_hash.as_slice()[..RAND_HASH_LENGTH / 2],
            &timestamp[3..],
        ]
        .concat();

        rand_hash.try_into().expect("rand hash has fixed length")
    }

    pub fn new(identity: PrivateIdentity, name: DestinationName) -> Self {
        let address_hash = create_address_hash(&identity, &name);
        let pub_identity = identity.as_identity().clone();

        Self {
            direction: PhantomData,
            r#type: PhantomData,
            identity,
            desc: DestinationDesc {
                identity: pub_identity,
                name,
                address_hash,
                ratchet_public_key: None,
            },
            accept_link_requests: true,
            prove_packets: false,
            ratchet_secret: None,
            default_app_data: None,
        }
    }

    pub fn enable_ratchet<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) {
        let secret = StaticSecret::random_from_rng(rng);
        let public = PublicKey::from(&secret);
        self.desc.ratchet_public_key = Some(public.to_bytes());
        self.ratchet_secret = Some(secret);
    }

    /// Set the app data to announce when a caller does not supply any.
    ///
    /// The reference implementation attaches `default_app_data` to every
    /// announce and path response the destination emits, and that matters for
    /// more than cosmetics: an LXMF delivery destination publishes its display
    /// name *and* the stamp cost it requires there. Without a default, this SDK
    /// answered a path request for a locally-owned destination with an
    /// app-data-less announce, so a client that had pruned the destination
    /// could not re-learn those requirements from the path response.
    ///
    /// Call this whenever the app data changes (e.g. on a display-name edit).
    /// An explicit `app_data` argument to [`announce`](Self::announce) or
    /// [`path_response`](Self::path_response) always takes precedence.
    pub fn set_default_app_data(&mut self, app_data: Option<Vec<u8>>) {
        self.default_app_data = app_data;
    }

    /// The app data announced when the caller supplies none, if any.
    pub fn default_app_data(&self) -> Option<&[u8]> {
        self.default_app_data.as_deref()
    }

    pub fn announce<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        app_data: Option<&[u8]>,
    ) -> Result<Packet, RnsError> {
        let timestamp_secs = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as u64;
        let rand_hash = self.build_announce_rand_hash(rng, timestamp_secs);
        self.announce_with_rand_hash(rand_hash, app_data)
    }

    pub fn path_response<R: CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        app_data: Option<&[u8]>,
    ) -> Result<Packet, RnsError> {
        let mut announce = self.announce(rng, app_data)?;
        announce.context = PacketContext::PathResponse;

        Ok(announce)
    }

    /// Assemble an announce packet for this destination with the given random
    /// hash. The hash is normally produced by [`Self::announce`]; tests inject
    /// a deterministic value here to reproduce golden wire vectors.
    fn announce_with_rand_hash(
        &self,
        rand_hash: [u8; RAND_HASH_LENGTH],
        app_data: Option<&[u8]>,
    ) -> Result<Packet, RnsError> {
        let packet_data = self.build_announce_packet_data(&rand_hash, app_data)?;

        Ok(Packet {
            header: Header {
                ifac_flag: IfacFlag::Open,
                header_type: HeaderType::Type1,
                context_flag: if self.desc.ratchet_public_key.is_some() {
                    ContextFlag::Set
                } else {
                    ContextFlag::Unset
                },
                propagation_type: PropagationType::Broadcast,
                destination_type: DestinationType::Single,
                packet_type: PacketType::Announce,
                hops: 0,
            },
            ifac: None,
            destination: self.desc.address_hash,
            transport: None,
            context: PacketContext::None,
            data: packet_data,
        })
    }

    pub fn handle_packet(&mut self, packet: &Packet) -> DestinationHandleStatus {
        if self.desc.address_hash != packet.destination {
            return DestinationHandleStatus::None;
        }

        match packet.header.packet_type {
            PacketType::LinkRequest => {
                if self.accept_link_requests {
                    return DestinationHandleStatus::LinkProof;
                }
            }
            _ => {}
        }

        DestinationHandleStatus::None
    }

    pub fn set_accept_link_requests(&mut self, accept_link_requests: bool) {
        self.accept_link_requests = accept_link_requests;
    }

    pub fn set_prove_packets(&mut self, prove_packets: bool) {
        self.prove_packets = prove_packets;
    }

    pub fn prove_packets(&self) -> bool {
        self.prove_packets
    }

    pub fn proof_packet(&self, packet_hash: &Hash) -> Packet {
        let signature = self.identity.sign(packet_hash.as_slice());

        let mut packet_data = PacketDataBuffer::new();
        packet_data.write(packet_hash.as_slice());
        packet_data.write(&signature.to_bytes());

        Packet {
            header: Header {
                destination_type: DestinationType::Single,
                packet_type: PacketType::Proof,
                ..Default::default()
            },
            ifac: None,
            destination: AddressHash::new_from_hash(packet_hash),
            transport: None,
            context: PacketContext::None,
            data: packet_data,
        }
    }

    pub fn sign_key(&self) -> &SigningKey {
        self.identity.sign_key()
    }

    pub fn decrypt<'a>(&self, data: &[u8], out_buf: &'a mut [u8]) -> Result<&'a [u8], RnsError> {
        let mut rng = UnwrapErr(SysRng);
        self.identity.decrypt_packet(
            &mut rng,
            data,
            Some(self.identity.as_address_hash_slice()),
            out_buf,
        )
    }
}

impl Destination<Identity, Output, Single> {
    pub fn new(identity: Identity, name: DestinationName) -> Self {
        let address_hash = create_address_hash(&identity, &name);
        Self {
            direction: PhantomData,
            r#type: PhantomData,
            identity,
            desc: DestinationDesc {
                identity,
                name,
                address_hash,
                ratchet_public_key: None,
            },
            accept_link_requests: false,
            prove_packets: false,
            ratchet_secret: None,
            default_app_data: None,
        }
    }

    pub fn new_from_desc(desc: DestinationDesc) -> Self {
        Self {
            direction: PhantomData,
            r#type: PhantomData,
            identity: desc.identity,
            desc,
            accept_link_requests: false,
            prove_packets: false,
            ratchet_secret: None,
            default_app_data: None,
        }
    }

    pub fn data_packet(&self, data: &[u8]) -> Result<Packet, RnsError> {
        if data.len() > ENCRYPTED_PACKET_MDU {
            return Err(RnsError::OutOfMemory);
        }

        let mut packet_data = PacketDataBuffer::new();

        let cipher_text_len = {
            let mut rng = UnwrapErr(SysRng);
            let cipher_text = if let Some(ratchet_public_key) = self.desc.ratchet_public_key {
                self.identity.encrypt_packet_to_public_key(
                    &mut rng,
                    &PublicKey::from(ratchet_public_key),
                    data,
                    Some(self.identity.as_address_hash_slice()),
                    packet_data.acquire_buf(
                        data.len()
                            + RETICULUM_EC_PUBLIC_KEY_SIZE
                            + RETICULUM_TOKEN_OVERHEAD
                            + RETICULUM_AES_BLOCK_SIZE,
                    ),
                )?
            } else {
                self.identity.encrypt_packet(
                    &mut rng,
                    data,
                    Some(self.identity.as_address_hash_slice()),
                    packet_data.acquire_buf(
                        data.len()
                            + RETICULUM_EC_PUBLIC_KEY_SIZE
                            + RETICULUM_TOKEN_OVERHEAD
                            + RETICULUM_AES_BLOCK_SIZE,
                    ),
                )?
            };
            cipher_text.len()
        };

        packet_data.resize(cipher_text_len);

        Ok(Packet {
            header: Header {
                destination_type: DestinationType::Single,
                packet_type: PacketType::Data,
                ..Default::default()
            },
            ifac: None,
            destination: self.desc.address_hash,
            transport: None,
            context: PacketContext::None,
            data: packet_data,
        })
    }
}

impl<D: Direction> Destination<EmptyIdentity, D, Plain> {
    pub fn new(identity: EmptyIdentity, name: DestinationName) -> Self {
        let address_hash = create_address_hash(&identity, &name);
        Self {
            direction: PhantomData,
            r#type: PhantomData,
            identity,
            desc: DestinationDesc {
                identity: Default::default(),
                name,
                address_hash,
                ratchet_public_key: None,
            },
            accept_link_requests: false,
            prove_packets: false,
            ratchet_secret: None,
            default_app_data: None,
        }
    }
}

fn create_address_hash<I: HashIdentity>(identity: &I, name: &DestinationName) -> AddressHash {
    AddressHash::new_from_hash(&Hash::new(
        Hash::generator()
            .chain_update(name.as_name_hash_slice())
            .chain_update(identity.as_address_hash_slice())
            .finalize()
            .into(),
    ))
}

pub type SingleInputDestination = Destination<PrivateIdentity, Input, Single>;
pub type SingleOutputDestination = Destination<Identity, Output, Single>;
pub type PlainInputDestination = Destination<EmptyIdentity, Input, Plain>;
pub type PlainOutputDestination = Destination<EmptyIdentity, Output, Plain>;

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signature, SIGNATURE_LENGTH};
    use getrandom::SysRng;
    use rand_core::UnwrapErr;
    use sha2::Digest;
    use x25519_dalek::{PublicKey, StaticSecret};

    use crate::buffer::OutputBuffer;
    use crate::hash::{AddressHash, Hash};
    use crate::identity::{PrivateIdentity, PUBLIC_KEY_LENGTH};
    use crate::packet::{
        ContextFlag, PacketContext, PacketDataBuffer, PacketType, ENCRYPTED_PACKET_MDU,
    };
    use crate::serde::Serialize;
    use crate::test_vectors;

    use super::{
        ANNOUNCE_EXT_PAYLOAD_LENGTH, DestinationAnnounce, DestinationName, SingleInputDestination,
        RAND_HASH_LENGTH,
    };

    fn python_announce_rand_hash() -> [u8; RAND_HASH_LENGTH] {
        let timestamp = test_vectors::FIXED_ANNOUNCE_TIMESTAMP.to_be_bytes();
        let mut rand_hash = [0u8; RAND_HASH_LENGTH];
        rand_hash[..RAND_HASH_LENGTH / 2].copy_from_slice(
            &test_vectors::FIXED_ANNOUNCE_RANDOM_HASH_BYTES[..RAND_HASH_LENGTH / 2],
        );
        rand_hash[RAND_HASH_LENGTH / 2..].copy_from_slice(&timestamp[3..]);
        rand_hash
    }

    #[test]
    fn create_announce() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);

        let single_in_destination =
            SingleInputDestination::new(identity, DestinationName::new("test", "in"));

        let announce_packet = single_in_destination
            .announce(&mut rng, None)
            .expect("valid announce packet");

        assert_eq!(
            announce_packet.header.packet_type,
            crate::packet::PacketType::Announce
        );
        assert_eq!(
            announce_packet.destination,
            single_in_destination.desc.address_hash
        );
        assert_eq!(announce_packet.context, crate::packet::PacketContext::None);
        DestinationAnnounce::validate(&announce_packet).expect("announce validates");
    }

    /// The app data a path response carries has to match the destination's
    /// regular announces, otherwise a peer that has just lost its path entry
    /// cannot re-learn anything from it. The reference gets this by answering
    /// with the destination's `default_app_data`; `None` must mean "use the
    /// default", not "announce nothing".
    #[test]
    fn a_path_response_carries_the_default_app_data() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);

        let mut dest = SingleInputDestination::new(identity, DestinationName::new("test", "in"));
        let app_data = b"some-app-data".to_vec();
        dest.set_default_app_data(Some(app_data.clone()));

        let packet = dest.path_response(&mut rng, None).expect("path response");
        let (_, emitted) = DestinationAnnounce::validate(&packet).expect("validates");

        assert_eq!(emitted, app_data.as_slice());
    }

    #[test]
    fn an_explicit_app_data_overrides_the_default() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);

        let mut dest = SingleInputDestination::new(identity, DestinationName::new("test", "in"));
        dest.set_default_app_data(Some(b"the-default".to_vec()));

        let packet = dest
            .announce(&mut rng, Some(b"explicit"))
            .expect("announce");
        let (_, emitted) = DestinationAnnounce::validate(&packet).expect("validates");

        assert_eq!(emitted, b"explicit");
    }

    #[test]
    fn the_default_app_data_can_be_set_and_cleared() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);
        let mut dest = SingleInputDestination::new(identity, DestinationName::new("test", "in"));

        assert_eq!(dest.default_app_data(), None);
        let bare = dest.announce(&mut rng, None).expect("announce");
        let (_, emitted) = DestinationAnnounce::validate(&bare).expect("validates");
        assert!(emitted.is_empty());

        dest.set_default_app_data(Some(b"set".to_vec()));
        assert_eq!(dest.default_app_data(), Some(&b"set"[..]));

        // Clearing it must take effect, not leave a stale value behind.
        dest.set_default_app_data(None);
        assert_eq!(dest.default_app_data(), None);
        let cleared = dest.announce(&mut rng, None).expect("announce");
        let (_, emitted) = DestinationAnnounce::validate(&cleared).expect("validates");
        assert!(emitted.is_empty());
    }

    /// The app data is written both inside the signed region and onto the wire.
    /// If only the signature covered it, the announce would be unverifiable.
    #[test]
    fn a_default_app_data_announce_has_a_valid_signature() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);

        let mut dest = SingleInputDestination::new(identity, DestinationName::new("test", "in"));
        dest.set_default_app_data(Some(b"signed-app-data".to_vec()));

        let packet = dest.announce(&mut rng, None).expect("announce");
        let (validated, emitted) = DestinationAnnounce::validate(&packet).expect("validates");

        assert_eq!(validated.desc.address_hash, dest.desc.address_hash);
        assert_eq!(emitted, b"signed-app-data");
    }

    /// Later reticulum implementations append an 18-byte stamp extension
    /// payload to announce app_data: `[0xC1, flags, stamp[14], cost_lo,
    /// cost_hi]`. `validate()` must verify the signature over the full
    /// payload and then strip the trailer from the app_data returned to
    /// applications.
    #[test]
    fn validate_strips_rns_announce_stamp_extension() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);
        let destination =
            SingleInputDestination::new(identity, DestinationName::new("test", "stamped"));

        // Captured from a live RNS 1.6 announce for "noDNS1".
        let name = b"noDNS1";
        let ext_payload: [u8; ANNOUNCE_EXT_PAYLOAD_LENGTH] = [
            0xC1, 0x00, 0x1A, 0x35, 0x07, 0xAC, 0x60, 0xEE, 0xDD, 0xE4, 0x89, 0x50, 0x38, 0xD5,
            0xFC, 0xB0, 0xCD, 0x11,
        ];
        let mut app_data = name.to_vec();
        app_data.extend_from_slice(&ext_payload);

        // The trailer is part of the signed data, so signing the combined
        // payload must validate before stripping.
        let packet = destination
            .announce(&mut rng, Some(app_data.as_slice()))
            .expect("announce");
        let (validated, emitted) = DestinationAnnounce::validate(&packet).expect("validates");
        assert_eq!(validated.desc.address_hash, destination.desc.address_hash);
        assert_eq!(emitted, name);

        // An announce whose app_data consists solely of the extension payload
        // yields empty app_data, matching the reference setting it to None.
        let packet = destination
            .announce(&mut rng, Some(ext_payload.as_slice()))
            .expect("announce");
        let (_, emitted) = DestinationAnnounce::validate(&packet).expect("validates");
        assert!(emitted.is_empty());
    }

    #[test]
    fn validate_strips_stamp_extension_from_msgpack_app_data() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);
        let destination =
            SingleInputDestination::new(identity, DestinationName::new("test", "stamped.msgpack"));

        // Captured LXMF delivery announce app_data: msgpack
        // `[b"Mobtui 📱", None, [0], None]` followed by the stamp trailer.
        let raw = test_vectors::decode_hex(
            "94c40b4d6f6274756920f09f93b1c09100c0c10026e6b0a1f83df7d64f59a25c27c5800c",
        );
        let expected = test_vectors::decode_hex("94c40b4d6f6274756920f09f93b1c09100c0");

        let packet = destination
            .announce(&mut rng, Some(raw.as_slice()))
            .expect("announce");
        let (_, emitted) = DestinationAnnounce::validate(&packet).expect("validates");
        assert_eq!(emitted, expected.as_slice());
    }

    #[test]
    fn validate_keeps_app_data_with_unrecognized_extension_trailer() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);
        let destination =
            SingleInputDestination::new(identity, DestinationName::new("test", "notstamped"));

        let valid_trailer: [u8; ANNOUNCE_EXT_PAYLOAD_LENGTH] = [
            0xC1, 0x00, 0x1A, 0x35, 0x07, 0xAC, 0x60, 0xEE, 0xDD, 0xE4, 0x89, 0x50, 0x38, 0xD5,
            0xFC, 0xB0, 0xCD, 0x11,
        ];

        let mut wrong_marker = valid_trailer;
        wrong_marker[0] = 0xC0;

        let mut extended = valid_trailer;
        extended[ANNOUNCE_EXT_PAYLOAD_LENGTH - 1] |= 0x80;

        let mut cost_too_high = valid_trailer;
        // 100.0039 in 8.8 fixed point exceeds STAMP_COST_CAP (100).
        cost_too_high[ANNOUNCE_EXT_PAYLOAD_LENGTH - 2] = 0x01;
        cost_too_high[ANNOUNCE_EXT_PAYLOAD_LENGTH - 1] = 0x64;

        for trailer in [wrong_marker, extended, cost_too_high] {
            let mut app_data = b"name".to_vec();
            app_data.extend_from_slice(&trailer);

            let packet = destination
                .announce(&mut rng, Some(app_data.as_slice()))
                .expect("announce");
            let (_, emitted) = DestinationAnnounce::validate(&packet).expect("validates");
            assert_eq!(
                emitted,
                app_data.as_slice(),
                "unrecognized trailer must be left in app_data"
            );
        }

        // Payloads shorter than the extension trailer cannot contain one.
        let short = b"short-app-data".to_vec();
        let packet = destination
            .announce(&mut rng, Some(short.as_slice()))
            .expect("announce");
        let (_, emitted) = DestinationAnnounce::validate(&packet).expect("validates");
        assert_eq!(emitted, short.as_slice());
    }

    #[test]
    fn create_path_request_hash() {
        let name = DestinationName::new("rnstransport", "path.request");

        assert_eq!(
            name.hash.to_string(),
            "7926bbe7dd7f9aba88b061551600a25d06ef0f7578202730bd2f224200715efe"
        );
        assert_eq!(
            Hash::new_from_slice(name.as_name_hash_slice()).to_string(),
            "6b9f66014d9853faab220fba47d027615ec53a8b35c2d620d1f4e0da65de3008"
        );
    }

    #[test]
    fn create_destination_hash_without_aspects_matches_python() {
        let mut identity_hash_bytes = [0u8; crate::hash::ADDRESS_HASH_SIZE];
        identity_hash_bytes.copy_from_slice(&test_vectors::decode_hex(
            "f9cd9aa2712d27402dcccb26643c520a",
        ));
        let identity_hash = AddressHash::new(identity_hash_bytes);
        let name = DestinationName::new("kallisti5 desktop", "");

        assert_eq!(
            name.hash.to_string(),
            "8bad7554c1eef952c038463e10b382d9f0cd248e14ceb0edb8ce583e5d461ae8"
        );
        let destination_hash = AddressHash::new_from_hash(&Hash::new(
            Hash::generator()
                .chain_update(name.as_name_hash_slice())
                .chain_update(identity_hash.as_slice())
                .finalize()
                .into(),
        ));
        assert_eq!(
            destination_hash.to_string(),
            "/a03387d93d7059f3ef2f8306a13e043c/"
        );
    }

    #[test]
    fn compare_announce() {
        let priv_identity = test_vectors::fixed_private_identity();

        let destination = SingleInputDestination::new(
            priv_identity,
            DestinationName::new("example_utilities", "announcesample.fruits"),
        );

        assert_eq!(
            destination.desc.address_hash.to_string(),
            "/2419dca3c93718497b91990373df1503/"
        );
        assert_eq!(
            destination.desc.name.hash.to_string(),
            "6f233dfd9aa4cbd4a1e26592edf0627d9ad547d147c9f077d9fd1ce838aa46ee"
        );

        let announce = destination
            .announce_with_rand_hash(python_announce_rand_hash(), None)
            .expect("valid announce packet");

        let mut output_data = [0u8; 4096];
        let mut buffer = OutputBuffer::new(&mut output_data);

        announce.serialize(&mut buffer).expect("correct data");

        assert_eq!(announce.header.packet_type, PacketType::Announce);
        assert_eq!(
            buffer.as_slice(),
            test_vectors::decode_hex(test_vectors::ANNOUNCE_PACKET_HEX)
        );
        DestinationAnnounce::validate(&announce).expect("announce validates");
    }

    #[test]
    fn validate_rejects_announce_with_wrong_destination_hash() {
        let priv_identity = test_vectors::fixed_private_identity();

        let destination = SingleInputDestination::new(
            priv_identity,
            DestinationName::new("example_utilities", "announcesample.fruits"),
        );

        let mut announce = destination
            .announce_with_rand_hash(python_announce_rand_hash(), None)
            .expect("valid announce packet");
        announce.destination = AddressHash::new_from_slice(b"not the announced destination");

        assert!(matches!(
            DestinationAnnounce::validate(&announce),
            Err(crate::error::RnsError::IncorrectHash)
        ));
    }

    #[test]
    fn validate_rejects_announce_with_non_single_destination_type() {
        let priv_identity = test_vectors::fixed_private_identity();

        let destination = SingleInputDestination::new(
            priv_identity,
            DestinationName::new("example_utilities", "announcesample.fruits"),
        );

        let mut announce = destination
            .announce_with_rand_hash(python_announce_rand_hash(), None)
            .expect("valid announce packet");
        announce.header.destination_type = crate::packet::DestinationType::Plain;

        assert!(matches!(
            DestinationAnnounce::validate(&announce),
            Err(crate::error::RnsError::PacketError)
        ));
    }

    #[test]
    fn compare_path_response() {
        let priv_identity = test_vectors::fixed_private_identity();
        let destination = SingleInputDestination::new(
            priv_identity,
            DestinationName::new("example_utilities", "announcesample.fruits"),
        );

        let announce = destination
            .announce_with_rand_hash(python_announce_rand_hash(), None)
            .expect("valid announce packet");
        let mut path_response = announce.clone();
        path_response.context = PacketContext::PathResponse;

        let mut output_data = [0u8; 4096];
        let mut buffer = OutputBuffer::new(&mut output_data);
        path_response.serialize(&mut buffer).expect("correct data");

        assert_eq!(
            buffer.as_slice(),
            test_vectors::decode_hex(test_vectors::PATH_RESPONSE_PACKET_HEX)
        );
        DestinationAnnounce::validate(&path_response).expect("path response validates");
    }

    #[test]
    fn validate_ratchet_announce() {
        let priv_identity = test_vectors::fixed_private_identity();
        let destination = SingleInputDestination::new(
            priv_identity,
            DestinationName::new("example_utilities", "announcesample.fruits"),
        );

        let rand_hash = python_announce_rand_hash();
        let ratchet = [0x42u8; PUBLIC_KEY_LENGTH];
        let app_data = b"ratchet announce";
        let pub_key = destination.identity.as_identity().public_key_bytes();
        let verifying_key = destination.identity.as_identity().verifying_key_bytes();

        let mut signed_data = PacketDataBuffer::new();
        signed_data
            .chain_write(destination.desc.address_hash.as_slice())
            .chain_write(pub_key)
            .chain_write(verifying_key)
            .chain_write(destination.desc.name.as_name_hash_slice())
            .chain_write(&rand_hash)
            .chain_write(&ratchet)
            .chain_write(app_data);

        let signature = destination.identity.sign(signed_data.as_slice());

        let mut announce = destination
            .announce_with_rand_hash(rand_hash, Some(app_data))
            .expect("valid announce packet");
        let mut packet_data = PacketDataBuffer::new();
        packet_data
            .chain_write(pub_key)
            .chain_write(verifying_key)
            .chain_write(destination.desc.name.as_name_hash_slice())
            .chain_write(&rand_hash)
            .chain_write(&ratchet)
            .chain_write(&signature.to_bytes())
            .chain_write(app_data);

        announce.header.context_flag = ContextFlag::Set;
        announce.data = packet_data;

        let (validated_destination, _) =
            DestinationAnnounce::validate(&announce).expect("ratchet announce validates");
        assert_eq!(validated_destination.desc.ratchet_public_key, Some(ratchet));
    }

    #[test]
    fn ratchet_announce_encrypts_outbound_packets_to_ratchet_key() {
        let priv_identity = test_vectors::fixed_private_identity();
        let destination = SingleInputDestination::new(
            priv_identity,
            DestinationName::new("example_utilities", "announcesample.fruits"),
        );

        let rand_hash = python_announce_rand_hash();
        let ratchet_secret = StaticSecret::from([0x24u8; PUBLIC_KEY_LENGTH]);
        let ratchet_public = PublicKey::from(&ratchet_secret);
        let ratchet = ratchet_public.to_bytes();
        let pub_key = destination.identity.as_identity().public_key_bytes();
        let verifying_key = destination.identity.as_identity().verifying_key_bytes();

        let mut signed_data = PacketDataBuffer::new();
        signed_data
            .chain_write(destination.desc.address_hash.as_slice())
            .chain_write(pub_key)
            .chain_write(verifying_key)
            .chain_write(destination.desc.name.as_name_hash_slice())
            .chain_write(&rand_hash)
            .chain_write(&ratchet);

        let signature = destination.identity.sign(signed_data.as_slice());

        let mut packet_data = PacketDataBuffer::new();
        packet_data
            .chain_write(pub_key)
            .chain_write(verifying_key)
            .chain_write(destination.desc.name.as_name_hash_slice())
            .chain_write(&rand_hash)
            .chain_write(&ratchet)
            .chain_write(&signature.to_bytes());

        let mut announce = destination
            .announce_with_rand_hash(rand_hash, None)
            .expect("valid announce packet");
        announce.header.context_flag = ContextFlag::Set;
        announce.data = packet_data;

        let (output_destination, _) =
            DestinationAnnounce::validate(&announce).expect("ratchet announce validates");
        let packet = output_destination
            .data_packet(b"ratchet encrypted payload")
            .expect("ratchet-encrypted data packet");

        let ratchet_identity = PrivateIdentity::new(ratchet_secret, destination.sign_key().clone());
        let mut plain_text = [0u8; crate::packet::PACKET_MDU];
        let mut rng = UnwrapErr(SysRng);
        let decrypted = ratchet_identity
            .decrypt_packet(
                &mut rng,
                packet.data.as_slice(),
                Some(destination.identity.as_identity().address_hash.as_slice()),
                &mut plain_text,
            )
            .expect("decrypted with ratchet private key");

        assert_eq!(decrypted, b"ratchet encrypted payload");
    }

    #[test]
    fn check_announce() {
        let mut rng = UnwrapErr(SysRng);
        let priv_identity = PrivateIdentity::new_from_rand(&mut rng);

        let destination = SingleInputDestination::new(
            priv_identity,
            DestinationName::new("example_utilities", "announcesample.fruits"),
        );

        let announce = destination
            .announce(&mut rng, None)
            .expect("valid announce packet");

        DestinationAnnounce::validate(&announce).expect("valid announce");
    }

    #[test]
    fn create_explicit_packet_proof() {
        let identity = test_vectors::fixed_private_identity();
        let destination = SingleInputDestination::new(
            identity,
            DestinationName::new("example_utilities", "announcesample.fruits"),
        );
        let packet_hash = Hash::new_from_slice(b"probe packet");
        let proof = destination.proof_packet(&packet_hash);

        assert_eq!(proof.destination, packet_hash.into());
        assert_eq!(proof.header.packet_type, crate::packet::PacketType::Proof);
        assert_eq!(proof.data.len(), crate::hash::HASH_SIZE + SIGNATURE_LENGTH);
        assert_eq!(
            &proof.data.as_slice()[..crate::hash::HASH_SIZE],
            packet_hash.as_slice()
        );

        let signature = Signature::from_slice(&proof.data.as_slice()[crate::hash::HASH_SIZE..])
            .expect("valid signature");

        destination
            .desc
            .identity
            .verify(packet_hash.as_slice(), &signature)
            .expect("signature validates");

        let mut output_data = [0u8; 4096];
        let mut buffer = OutputBuffer::new(&mut output_data);
        proof.serialize(&mut buffer).expect("serialized proof");
        assert_eq!(
            buffer.as_slice(),
            test_vectors::decode_hex(test_vectors::EXPLICIT_PACKET_PROOF_HEX)
        );
    }

    #[test]
    fn single_packet_roundtrip() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);
        let input_destination = SingleInputDestination::new(
            identity,
            DestinationName::new("example_utilities", "single.roundtrip"),
        );
        let output_destination =
            super::SingleOutputDestination::new_from_desc(input_destination.desc);

        let payload = b"hello over single destination";
        let packet = output_destination
            .data_packet(payload)
            .expect("encrypted single packet");

        assert_ne!(packet.data.as_slice(), payload);

        let mut plain_text = [0u8; crate::packet::PACKET_MDU];
        let decrypted = input_destination
            .decrypt(packet.data.as_slice(), &mut plain_text)
            .expect("decrypted single packet");

        assert_eq!(decrypted, payload);
    }

    #[test]
    fn single_packet_rejects_payload_over_encrypted_mdu() {
        let mut rng = UnwrapErr(SysRng);
        let identity = PrivateIdentity::new_from_rand(&mut rng);
        let input_destination = SingleInputDestination::new(
            identity,
            DestinationName::new("example_utilities", "single.mdu"),
        );
        let output_destination =
            super::SingleOutputDestination::new_from_desc(input_destination.desc);
        let payload = vec![0x42u8; ENCRYPTED_PACKET_MDU + 1];

        assert!(matches!(
            output_destination.data_packet(&payload),
            Err(crate::error::RnsError::OutOfMemory)
        ));
    }
}
