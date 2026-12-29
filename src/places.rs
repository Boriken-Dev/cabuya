//! Who may hold a listener's connections: seats for those that have proved nothing yet, and places for the links of proven peers.
//!
//! A connection costs whoever makes it nothing, so in a [`Lobby`] a newcomer always gets a seat, and one that waited gives it up. A
//! link has a proven peer, so in [`Places`] one too many is refused, unless the settings let a link that stands unused give way.
//! Neither reads a channel or closes one: each is handed what ends a connection, and calls it at most once, holding no lock.

use core::fmt;
use core::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

type End = Box<dyn FnOnce() + Send>;

fn lock<T>(held: &Mutex<T>) -> MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How many connections may wait before they prove anything. Any value is accepted, zero counts as one, and
/// [`non_defaults`](SeatLimits::non_defaults) lists what differs from the defaults. Start from [`Default`] and assign the fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, coqui_builder::Describe)]
#[map(deny_unknown_fields)]
#[non_exhaustive]
pub struct SeatLimits {
    /// Connections waiting at once. Default 16.
    #[map(default = SeatLimits::default().total)]
    pub total: usize,
    /// Connections waiting at once from one source. Default 4.
    #[map(default = SeatLimits::default().of_a_source)]
    pub of_a_source: usize,
    /// The IPv6 prefix length addresses are grouped by, in [`SeatLimits::source`]. Default 64.
    #[map(default = SeatLimits::default().ipv6_prefix)]
    pub ipv6_prefix: u8,
}

impl Default for SeatLimits {
    fn default() -> Self {
        Self {
            total: 16,
            of_a_source: 4,
            ipv6_prefix: 64,
        }
    }
}

impl SeatLimits {
    /// Every limit that differs from its default, named by key path.
    #[must_use]
    pub fn non_defaults(&self) -> Vec<coqui_builder::NonDefault> {
        coqui_builder::non_defaults(self)
    }

    /// Whom a connection from `address` is counted for: an IPv4 address, or an IPv6 network of
    /// [`ipv6_prefix`](SeatLimits::ipv6_prefix) bits. An IPv4 address written as IPv6 is the IPv4 address.
    #[must_use]
    pub fn source(&self, address: IpAddr) -> IpAddr {
        match address.to_canonical() {
            IpAddr::V6(v6) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.ipv6_prefix.min(128)))
                    .unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
            v4 @ IpAddr::V4(_) => v4,
        }
    }
}

struct Waiting<S> {
    number: u64,
    source: S,
    end: End,
}

struct Seats<S> {
    last: u64,
    /// The one that waited longest first.
    taken: Vec<Waiting<S>>,
}

/// The connections nothing is proven on yet, counted by where they come from: an address by [`SeatLimits::source`], a process, or
/// whatever else a listener can tell them apart by. A clone is the same lobby.
pub struct Lobby<S> {
    limits: SeatLimits,
    seats: Arc<Mutex<Seats<S>>>,
}

impl<S> Clone for Lobby<S> {
    fn clone(&self) -> Self {
        Self {
            limits: self.limits,
            seats: Arc::clone(&self.seats),
        }
    }
}

impl<S> fmt::Debug for Lobby<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lobby({} waiting)", lock(&self.seats).taken.len())
    }
}

/// A connection's seat, given up when this is dropped: once its peer is proven, or the connection ends.
#[must_use = "the seat is given up when this is dropped"]
pub struct Seat<S> {
    seats: Arc<Mutex<Seats<S>>>,
    number: u64,
}

impl<S> fmt::Debug for Seat<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Seat({})", self.number)
    }
}

impl<S: Clone + Eq> Lobby<S> {
    /// An empty lobby.
    #[must_use]
    pub fn new(limits: SeatLimits) -> Self {
        Self {
            limits,
            seats: Arc::new(Mutex::new(Seats {
                last: 0,
                taken: Vec::new(),
            })),
        }
    }

    /// The limits it keeps.
    #[must_use]
    pub const fn limits(&self) -> &SeatLimits {
        &self.limits
    }

    /// Seats a connection from `source`. `end` closes it when its seat is needed, and must not block: whoever enters next waits
    /// for it. Where closing waits for the peer, `end` shuts the socket, sets a flag that the serving thread looks at, or closes on
    /// a thread of its own. It has to end a carrier's handshake too, or a silent caller keeps its thread and socket after the seat
    /// is gone: for a connection from `address::Listener`, call `address::Ender::end`.
    ///
    /// A connection whose source is not known, such as one over a pipe, gets a source of its own: with one value for all of them
    /// they would push each other out. The total still holds them.
    ///
    /// When its source has all the seats one may have, the one of them that waited longest is ended. When every seat is taken, the
    /// one that waited longest of a source that holds the most is, so a few sources do not push out one that holds a single seat.
    pub fn enter(&self, source: S, end: impl FnOnce() + Send + 'static) -> Seat<S> {
        let mut seats = lock(&self.seats);
        let held_by = |of: &S| seats.taken.iter().filter(|w| w.source == *of).count();
        let leaves = if held_by(&source) >= self.limits.of_a_source.max(1) {
            seats.taken.iter().position(|w| w.source == source)
        } else if seats.taken.len() >= self.limits.total.max(1) {
            let most = seats.taken.iter().map(|w| held_by(&w.source)).max();
            seats
                .taken
                .iter()
                .position(|w| Some(held_by(&w.source)) == most)
        } else {
            None
        };
        let left = leaves.map(|at| seats.taken.remove(at));
        seats.last += 1;
        let number = seats.last;
        seats.taken.push(Waiting {
            number,
            source,
            end: Box::new(end),
        });
        drop(seats);
        if let Some(left) = left {
            (left.end)();
        }
        Seat {
            seats: Arc::clone(&self.seats),
            number,
        }
    }
}

impl<S> Drop for Seat<S> {
    fn drop(&mut self) {
        let mut seats = lock(&self.seats);
        let at = seats.taken.iter().position(|w| w.number == self.number);
        let gone = at.map(|at| seats.taken.remove(at));
        drop(seats);
        // Outside the lock: what it holds is the host's.
        drop(gone);
    }
}

/// How many links proven peers may hold. Any value is accepted, zero allows none, and
/// [`non_defaults`](PlaceLimits::non_defaults) lists what differs from the defaults. Start from [`Default`] and assign the fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, coqui_builder::Describe)]
#[map(deny_unknown_fields)]
#[non_exhaustive]
pub struct PlaceLimits {
    /// Links at once. Default 32.
    #[map(default = PlaceLimits::default().total)]
    pub total: usize,
    /// Links of one peer at once. Default 4.
    #[map(default = PlaceLimits::default().of_a_peer)]
    pub of_a_peer: usize,
    /// Links at once of peers the host does not know. Default 8.
    #[map(default = PlaceLimits::default().strangers)]
    pub strangers: usize,
    /// Links at once of peers the host does not know, from one source. Default 2.
    #[map(default = PlaceLimits::default().strangers_of_a_source)]
    pub strangers_of_a_source: usize,
    /// How long a link may stand unused before [`Places::end_idle`] ends it. With one, the link unused the longest also gives way
    /// to a newcomer; with none, which is the default, a link stands until it ends and one too many is refused.
    pub idle: Option<Duration>,
}

impl Default for PlaceLimits {
    fn default() -> Self {
        Self {
            total: 32,
            of_a_peer: 4,
            strangers: 8,
            strangers_of_a_source: 2,
            idle: None,
        }
    }
}

impl PlaceLimits {
    /// Every limit that differs from its default, named by key path.
    #[must_use]
    pub fn non_defaults(&self) -> Vec<coqui_builder::NonDefault> {
        coqui_builder::non_defaults(self)
    }
}

/// Whose link asks for a place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder<P, S> {
    /// The proven peer.
    pub peer: P,
    /// Whether the host knows it. A key costs nothing to make, so those it does not know have few places between them.
    pub known: bool,
    /// Where the link comes from, as in [`Lobby::enter`].
    pub source: S,
}

type UnusedSince = Box<dyn Fn() -> Option<Instant> + Send>;

struct Held<P, S> {
    number: u64,
    holder: Holder<P, S>,
    /// Since when it is unused. With none told yet the link counts as used.
    unused: Option<UnusedSince>,
    ended: Arc<AtomicBool>,
    end: End,
}

impl<P, S> Held<P, S> {
    fn unused_since(&self) -> Option<Instant> {
        self.unused.as_ref().and_then(|since| since())
    }

    fn leave(self) {
        self.ended.store(true, Ordering::SeqCst);
        (self.end)();
    }
}

struct Links<P, S> {
    last: u64,
    held: Vec<Held<P, S>>,
}

/// The links of proven peers. A clone is the same places.
pub struct Places<P, S> {
    limits: PlaceLimits,
    links: Arc<Mutex<Links<P, S>>>,
}

impl<P, S> Clone for Places<P, S> {
    fn clone(&self) -> Self {
        Self {
            limits: self.limits,
            links: Arc::clone(&self.links),
        }
    }
}

impl<P, S> fmt::Debug for Places<P, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Places({} held)", lock(&self.links).held.len())
    }
}

/// A link's place, given up when this is dropped.
#[must_use = "the place is given up when this is dropped"]
pub struct Place<P, S> {
    links: Arc<Mutex<Links<P, S>>>,
    number: u64,
    ended: Arc<AtomicBool>,
}

impl<P, S> fmt::Debug for Place<P, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Place({})", self.number)
    }
}

impl<P: Clone + Eq, S: Clone + Eq> Places<P, S> {
    /// Places nobody holds yet.
    #[must_use]
    pub fn new(limits: PlaceLimits) -> Self {
        Self {
            limits,
            links: Arc::new(Mutex::new(Links {
                last: 0,
                held: Vec::new(),
            })),
        }
    }

    /// The limits it keeps.
    #[must_use]
    pub const fn limits(&self) -> &PlaceLimits {
        &self.limits
    }

    /// A place for the link of `holder`, or `None` when there is none, and then no link has ended for it. `end` closes the link
    /// when it gives way or stood unused for too long, and must not block, as in [`Lobby::enter`].
    pub fn enter(
        &self,
        holder: Holder<P, S>,
        end: impl FnOnce() + Send + 'static,
    ) -> Option<Place<P, S>> {
        let mut links = lock(&self.links);
        let leaving = self.leaving(&links.held, &holder)?;
        let (left, stay): (Vec<_>, Vec<_>) = core::mem::take(&mut links.held)
            .into_iter()
            .partition(|held| leaving.contains(&held.number));
        links.held = stay;
        links.last += 1;
        let (number, ended) = (links.last, Arc::<AtomicBool>::default());
        links.held.push(Held {
            number,
            holder,
            unused: None,
            ended: Arc::clone(&ended),
            end: Box::new(end),
        });
        drop(links);
        left.into_iter().for_each(Held::leave);
        Some(Place {
            links: Arc::clone(&self.links),
            number,
            ended,
        })
    }

    /// The links that would have to end for one of `holder`, or `None` when that would not make room.
    fn leaving(&self, held: &[Held<P, S>], holder: &Holder<P, S>) -> Option<Vec<u64>> {
        type Counts<'a, P, S> = &'a dyn Fn(&Holder<P, S>) -> bool;
        let of_peer = |other: &Holder<P, S>| other.peer == holder.peer;
        let of_source = |other: &Holder<P, S>| !other.known && other.source == holder.source;
        let stranger = |other: &Holder<P, S>| !other.known;
        // The narrowest first, so that a link which ends for one limit also counts for the wider ones.
        let limits: [(bool, usize, Counts<'_, P, S>); 4] = [
            (true, self.limits.of_a_peer, &of_peer),
            (!holder.known, self.limits.strangers_of_a_source, &of_source),
            (!holder.known, self.limits.strangers, &stranger),
            (true, self.limits.total, &|_| true),
        ];
        // Asked once for each link, so that every limit is decided on the same answer.
        let unused: Vec<_> = held
            .iter()
            .map(|held| self.limits.idle.and_then(|_| held.unused_since()))
            .collect();
        let mut leaving = Vec::new();
        for (_, most, counts) in limits.into_iter().filter(|(applies, ..)| *applies) {
            loop {
                let staying = || {
                    held.iter()
                        .zip(&unused)
                        .filter(|(held, _)| counts(&held.holder) && !leaving.contains(&held.number))
                };
                if staying().count() < most {
                    break;
                }
                let (longest, _) = staying()
                    .filter_map(|(held, unused)| Some((held.number, (*unused)?)))
                    .min_by_key(|(_, since)| *since)?;
                leaving.push(longest);
            }
        }
        Some(leaving)
    }

    /// Ends the links that stood unused for [`PlaceLimits::idle`], and says when to ask again: `None` with no such limit. A host
    /// that sets one calls this from its listener's loop, or from a timer.
    pub fn end_idle(&self) -> Option<Duration> {
        let idle = self.limits.idle?;
        let mut links = lock(&self.links);
        let mut next = idle;
        let (stay, left): (Vec<_>, Vec<_>) = core::mem::take(&mut links.held)
            .into_iter()
            .partition(|held| {
                let left = held
                    .unused_since()
                    .map_or(idle, |since| idle.saturating_sub(since.elapsed()));
                if !left.is_zero() {
                    next = next.min(left);
                }
                !left.is_zero()
            });
        links.held = stay;
        drop(links);
        left.into_iter().for_each(Held::leave);
        Some(next)
    }
}

impl<P, S> Place<P, S> {
    /// Says how to tell since when the link is unused: `since` answers `None` while it is used, as
    /// [`Usage::unused_since`](crate::mux::Usage::unused_since) of its mux does. Until this is called the link counts as used,
    /// and gives way to nobody.
    ///
    /// `since` is asked with the places locked, so it must neither block nor use them.
    pub fn set_unused_since(&self, since: impl Fn() -> Option<Instant> + Send + 'static) {
        self.change(|held| held.unused = Some(Box::new(since)));
    }

    /// Whether the host knows the peer by now: a person may have let it in, or have taken that back.
    pub fn set_known(&self, known: bool) {
        self.change(|held| held.holder.known = known);
    }

    /// Whether the link was ended for another, or for standing unused.
    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }

    fn change(&self, change: impl FnOnce(&mut Held<P, S>)) {
        let mut links = lock(&self.links);
        if let Some(held) = links.held.iter_mut().find(|h| h.number == self.number) {
            change(held);
        }
    }
}

impl<P, S> Drop for Place<P, S> {
    fn drop(&mut self) {
        let mut links = lock(&self.links);
        let at = links.held.iter().position(|h| h.number == self.number);
        let gone = at.map(|at| links.held.remove(at));
        drop(links);
        drop(gone);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What was ended, by the name each connection was given.
    #[derive(Clone, Default)]
    struct Ended(Arc<Mutex<Vec<String>>>);

    impl Ended {
        fn end(&self, name: impl Into<String>) -> impl FnOnce() + Send + 'static {
            let (ended, name) = (Arc::clone(&self.0), name.into());
            move || lock(&ended).push(name)
        }

        fn take(&self) -> Vec<String> {
            core::mem::take(&mut *lock(&self.0))
        }
    }

    /// A link whose use a test sets.
    #[derive(Clone)]
    struct Use(Arc<Mutex<Option<Instant>>>);

    impl Use {
        fn unused_for(place: &Place<&'static str, u32>, seconds: u64) -> Self {
            let used = Self(Arc::new(Mutex::new(Some(
                Instant::now()
                    .checked_sub(Duration::from_secs(seconds))
                    .unwrap(),
            ))));
            let told = Arc::clone(&used.0);
            place.set_unused_since(move || *lock(&told));
            used
        }

        fn begin(&self) {
            *lock(&self.0) = None;
        }
    }

    fn known(peer: &'static str, source: u32) -> Holder<&'static str, u32> {
        Holder {
            peer,
            known: true,
            source,
        }
    }

    fn stranger(peer: &'static str, source: u32) -> Holder<&'static str, u32> {
        Holder {
            known: false,
            ..known(peer, source)
        }
    }

    fn giving_way() -> PlaceLimits {
        PlaceLimits {
            idle: Some(Duration::from_secs(60)),
            ..PlaceLimits::default()
        }
    }

    #[test]
    fn one_source_ends_its_own_oldest_and_nobody_elses() {
        let (lobby, ended) = (Lobby::new(SeatLimits::default()), Ended::default());
        let _other = lobby.enter(2, ended.end("other"));
        let _held: Vec<_> = (0..6)
            .map(|n| lobby.enter(1, ended.end(n.to_string())))
            .collect();
        assert_eq!(ended.take(), ["0", "1"]);
    }

    #[test]
    fn a_full_lobby_seats_a_newcomer_at_the_cost_of_a_source_that_holds_the_most() {
        let (lobby, ended) = (Lobby::new(SeatLimits::default()), Ended::default());
        let _single = lobby.enter(100, ended.end("single"));
        let _few: Vec<_> = (0..15)
            .map(|n| lobby.enter(n / 4, ended.end(n.to_string())))
            .collect();
        let _newcomer = lobby.enter(200, ended.end("newcomer"));
        assert_eq!(ended.take(), ["0"]);
        assert_eq!(lock(&lobby.seats).taken.len(), 16);
    }

    #[test]
    fn a_seat_given_up_is_free_again_and_ends_nothing() {
        let (lobby, ended) = (Lobby::new(SeatLimits::default()), Ended::default());
        for n in 0..20 {
            drop(lobby.enter(1, ended.end(n.to_string())));
        }
        assert!(ended.take().is_empty() && lock(&lobby.seats).taken.is_empty());
    }

    #[test]
    fn limits_of_zero_seat_one_connection() {
        let ended = Ended::default();
        let lobby = Lobby::new(SeatLimits {
            total: 0,
            of_a_source: 0,
            ..SeatLimits::default()
        });
        let _first = lobby.enter(1, ended.end("first"));
        let _second = lobby.enter(2, ended.end("second"));
        assert_eq!(ended.take(), ["first"]);
    }

    #[test]
    fn an_ipv6_address_is_counted_by_its_network() {
        let source = |limits: &SeatLimits, text: &str| limits.source(text.parse().unwrap());
        let limits = SeatLimits::default();
        assert_eq!(
            source(&limits, "2001:db8:1:2:3::4"),
            source(&limits, "2001:db8:1:2:ffff::1")
        );
        assert_ne!(
            source(&limits, "2001:db8:1:2::1"),
            source(&limits, "2001:db8:1:3::1")
        );
        assert_eq!(
            source(&limits, "::ffff:192.0.2.1"),
            source(&limits, "192.0.2.1")
        );
        let with = |ipv6_prefix| SeatLimits {
            ipv6_prefix,
            ..SeatLimits::default()
        };
        assert_eq!(
            source(&with(48), "2001:db8:1:2::1"),
            source(&with(48), "2001:db8:1:3::1")
        );
        assert_eq!(source(&with(0), "2001:db8::1"), source(&with(0), "::"));
        assert_ne!(source(&with(200), "::1"), source(&with(200), "::2"));
    }

    #[test]
    fn with_no_idle_limit_one_too_many_is_refused_and_none_ends() {
        let (places, ended) = (Places::new(PlaceLimits::default()), Ended::default());
        let mut held: Vec<_> = (0..4)
            .map(|_| places.enter(known("a", 1), ended.end("a")).unwrap())
            .collect();
        for place in &held {
            Use::unused_for(place, 50);
        }
        assert!(places.enter(known("a", 1), || {}).is_none());
        assert!(places.enter(known("b", 1), || {}).is_some());
        assert!(places.end_idle().is_none() && ended.take().is_empty());
        held.pop();
        assert!(places.enter(known("a", 1), || {}).is_some());
    }

    #[test]
    fn the_link_unused_the_longest_gives_way_and_a_used_one_does_not() {
        let (places, ended) = (Places::new(giving_way()), Ended::default());
        let held: Vec<_> = (0..4)
            .map(|n| {
                places
                    .enter(known("a", 1), ended.end(n.to_string()))
                    .unwrap()
            })
            .collect();
        // Told nothing yet, a link counts as used.
        assert!(places.enter(known("a", 1), || {}).is_none());
        let used: Vec<_> = held
            .iter()
            .zip([40, 30, 20, 10])
            .map(|(place, seconds)| Use::unused_for(place, seconds))
            .collect();
        used[0].begin();
        let more = places.enter(known("a", 1), ended.end("more")).unwrap();
        assert_eq!(ended.take(), ["1"]);
        assert!(held[1].is_ended() && !held[0].is_ended() && !more.is_ended());
    }

    #[test]
    fn a_newcomer_that_is_refused_ends_no_link() {
        let (places, ended) = (Places::new(giving_way()), Ended::default());
        // One peer unknown here, with links from two sources: its own could give way, those of the source could not.
        let own: Vec<_> = (0..4)
            .map(|n| {
                places
                    .enter(stranger("a", n / 2), ended.end("own"))
                    .unwrap()
            })
            .collect();
        for place in &own {
            Use::unused_for(place, 30);
        }
        let _used: Vec<_> = (0..2)
            .map(|_| places.enter(stranger("b", 9), ended.end("used")).unwrap())
            .collect();
        assert!(places.enter(stranger("a", 9), || {}).is_none());
        assert!(ended.take().is_empty() && !own.iter().any(Place::is_ended));
        // From elsewhere it has a place, at the cost of one link.
        assert!(places.enter(stranger("a", 8), || {}).is_some());
        assert_eq!(ended.take(), ["own"]);
    }

    #[test]
    fn peers_nobody_knows_take_no_place_of_those_that_are_known() {
        let (places, ended) = (Places::new(giving_way()), Ended::default());
        let names: Vec<&'static str> = (0..200).map(|n| &*n.to_string().leak()).collect();
        let _known: Vec<_> = names[..24]
            .iter()
            .map(|name| {
                let place = places.enter(known(name, 1), ended.end("known")).unwrap();
                Use::unused_for(&place, 50);
                place
            })
            .collect();
        let _flood: Vec<_> = names[24..]
            .iter()
            .zip(0..)
            .map(|(name, n)| {
                let place = places.enter(stranger(name, n / 50), ended.end("stranger"));
                let place = place.unwrap();
                Use::unused_for(&place, 10);
                place
            })
            .collect();
        assert!(ended.take().iter().all(|who| who == "stranger"));
        assert!(lock(&places.links).held.len() <= 32);
        let left = |source| {
            let links = lock(&places.links);
            let of = |held: &&Held<_, _>| !held.holder.known && held.holder.source == source;
            links.held.iter().filter(of).count()
        };
        assert!((0..4).all(|source| left(source) <= 2));
    }

    #[test]
    fn a_peer_let_in_meanwhile_is_no_stranger_any_more() {
        let places = Places::new(PlaceLimits::default());
        let first = places.enter(stranger("a", 1), || {}).unwrap();
        let _second = places.enter(stranger("b", 1), || {}).unwrap();
        assert!(places.enter(stranger("c", 1), || {}).is_none());
        first.set_known(true);
        assert!(places.enter(stranger("c", 1), || {}).is_some());
    }

    #[test]
    fn a_link_unused_for_too_long_ends_and_one_in_use_stays() {
        let (places, ended) = (Places::new(giving_way()), Ended::default());
        assert_eq!(places.end_idle(), Some(Duration::from_secs(60)));
        let hold = |name: &'static str| places.enter(known(name, 1), ended.end(name)).unwrap();
        let (used, unused, fresh) = (hold("used"), hold("unused"), hold("fresh"));
        Use::unused_for(&used, 90).begin();
        Use::unused_for(&unused, 90);
        Use::unused_for(&fresh, 20);
        let next = places.end_idle().unwrap();
        assert!(next <= Duration::from_secs(40) && next > Duration::from_secs(30));
        assert_eq!(ended.take(), ["unused"]);
        assert!(unused.is_ended() && !used.is_ended() && !fresh.is_ended());
    }

    #[test]
    fn what_ends_a_link_may_use_the_places_and_the_lobby() {
        let (places, lobby) = (
            Places::new(giving_way()),
            Lobby::new(SeatLimits {
                total: 1,
                ..SeatLimits::default()
            }),
        );
        let (again, seats) = (places.clone(), lobby.clone());
        let held = places
            .enter(known("a", 1), move || {
                again.end_idle();
            })
            .unwrap();
        Use::unused_for(&held, 90);
        places.end_idle();
        assert!(held.is_ended());
        let _first = lobby.enter(1, move || drop(seats.enter(3, || {})));
        let _second = lobby.enter(2, || {});
    }

    #[test]
    fn settings_say_what_differs_from_the_defaults() {
        assert!(SeatLimits::default().non_defaults().is_empty());
        assert!(PlaceLimits::default().non_defaults().is_empty());
        assert_eq!(giving_way().non_defaults().len(), 1);
    }
}
