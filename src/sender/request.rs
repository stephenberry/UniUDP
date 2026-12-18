use std::net::SocketAddr;

use crate::error::{Result, UniUdpError, ValidationContext};
use crate::types::{SendIdentityOverrides, SendOptions};

/// Request object for sending a message.
///
/// This combines destination, payload, transport options, and optional per-
/// message identity/auth overrides into one value to avoid combinatorial send
/// method signatures.
#[derive(Debug, Clone)]
pub struct SendRequest<'a> {
    pub(super) destination: SocketAddr,
    pub(super) data: &'a [u8],
    pub(super) options: SendOptions,
    pub(super) identity: SendIdentityOverrides,
}

impl<'a> SendRequest<'a> {
    #[must_use]
    pub fn new(destination: SocketAddr, data: &'a [u8]) -> Self {
        Self {
            destination,
            data,
            options: SendOptions::new(),
            identity: SendIdentityOverrides::new(),
        }
    }

    #[must_use]
    pub fn destination(&self) -> SocketAddr {
        self.destination
    }

    #[must_use]
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    #[must_use]
    pub fn options(&self) -> &SendOptions {
        &self.options
    }

    #[must_use]
    pub fn identity(&self) -> &SendIdentityOverrides {
        &self.identity
    }

    #[must_use]
    pub fn with_destination(mut self, destination: SocketAddr) -> Self {
        self.destination = destination;
        self
    }

    #[must_use]
    pub fn with_data<'b>(self, data: &'b [u8]) -> SendRequest<'b> {
        SendRequest {
            destination: self.destination,
            data,
            options: self.options,
            identity: self.identity,
        }
    }

    #[must_use]
    pub fn with_options(mut self, options: SendOptions) -> Self {
        self.options = options;
        self
    }

    #[must_use]
    pub fn with_identity(mut self, identity: SendIdentityOverrides) -> Self {
        self.identity = identity;
        self
    }
}

/// Request object for sending one message to several destinations under a
/// single message key.
///
/// Every destination receives the same packets with the same `message_id`.
/// Destinations must be distinct and there must be at least one.
///
/// A receiver that hears more than one copy (for example, from overlapping
/// broadcast domains) treats the extra copies like the repeats that
/// `redundancy > 1` sends. Copies that arrive while the message is being
/// reassembled count as replay rejections, or as source-policy rejections
/// when they come from a different source address; copies that arrive after
/// it completes count as duplicate packets. The message itself completes
/// once. With `strict_rejections` on, the first rejected copy fails the
/// receive instead, so avoid strict mode where copies can overlap.
#[derive(Debug, Clone)]
pub struct FanoutRequest<'a> {
    pub(super) destinations: &'a [SocketAddr],
    pub(super) data: &'a [u8],
    pub(super) options: SendOptions,
    pub(super) identity: SendIdentityOverrides,
}

impl<'a> FanoutRequest<'a> {
    #[must_use]
    pub fn new(destinations: &'a [SocketAddr], data: &'a [u8]) -> Self {
        Self {
            destinations,
            data,
            options: SendOptions::new(),
            identity: SendIdentityOverrides::new(),
        }
    }

    #[must_use]
    pub fn destinations(&self) -> &'a [SocketAddr] {
        self.destinations
    }

    #[must_use]
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    #[must_use]
    pub fn options(&self) -> &SendOptions {
        &self.options
    }

    #[must_use]
    pub fn identity(&self) -> &SendIdentityOverrides {
        &self.identity
    }

    #[must_use]
    pub fn with_options(mut self, options: SendOptions) -> Self {
        self.options = options;
        self
    }

    #[must_use]
    pub fn with_identity(mut self, identity: SendIdentityOverrides) -> Self {
        self.identity = identity;
        self
    }

    pub(super) fn validate_destinations(&self) -> Result<()> {
        if self.destinations.is_empty() {
            return Err(UniUdpError::validation_detail(
                ValidationContext::SendOptions,
                "fan-out send needs at least one destination",
                "destinations",
                ">= 1",
                "0",
            ));
        }
        for (index, destination) in self.destinations.iter().enumerate() {
            if self.destinations[..index].contains(destination) {
                return Err(UniUdpError::validation_detail(
                    ValidationContext::SendOptions,
                    "fan-out destinations must be distinct",
                    "destinations",
                    "distinct addresses",
                    format!("{destination} repeated"),
                ));
            }
        }
        Ok(())
    }
}
