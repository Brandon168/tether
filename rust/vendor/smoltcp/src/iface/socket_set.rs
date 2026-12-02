use core::fmt;
use managed::ManagedSlice;

use super::socket_meta::Meta;
use crate::socket::{AnySocket, Socket};

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
    /// TETHER: see SocketSet::park.
    pub(crate) parked: bool,
    /// TETHER: where its index is in SocketSet::awake while it isn't parked.
    #[cfg(feature = "alloc")]
    awake_at: usize,
}

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
    /// TETHER: the indices of the sockets that aren't parked, so the interface's walks over the
    /// set (every poll) don't touch the parked ones at all.
    #[cfg(feature = "alloc")]
    awake: alloc::vec::Vec<usize>,
}

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        SocketSet {
            sockets,
            #[cfg(feature = "alloc")]
            awake: alloc::vec::Vec::new(),
        }
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        #[allow(unused_variables)]
        fn put<'a>(
            index: usize,
            slot: &mut SocketStorage<'a>,
            socket: Socket<'a>,
            awake_at: usize,
        ) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item {
                    meta,
                    socket,
                    parked: false,
                    #[cfg(feature = "alloc")]
                    awake_at,
                }),
            };
            handle
        }

        let socket = socket.upcast();
        #[cfg(feature = "alloc")]
        let awake_at = self.awake.len();
        #[cfg(not(feature = "alloc"))]
        let awake_at = 0;

        let mut free = None;
        for (index, slot) in self.sockets.iter_mut().enumerate() {
            if slot.inner.is_none() {
                free = Some(index);
                break;
            }
        }
        let handle = match free {
            Some(index) => put(index, &mut self.sockets[index], socket, awake_at),
            None => match &mut self.sockets {
                ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
                #[cfg(feature = "alloc")]
                ManagedSlice::Owned(sockets) => {
                    sockets.push(SocketStorage { inner: None });
                    let index = sockets.len() - 1;
                    put(index, &mut sockets[index], socket, awake_at)
                }
            },
        };
        #[cfg(feature = "alloc")]
        self.awake.push(handle.0);
        handle
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => T::downcast_mut(&mut item.socket)
                .expect("handle refers to a socket of a wrong type"),
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// TETHER: parks a socket, or wakes it. A parked socket is invisible to the interface: no
    /// ingress, no egress, no poll time, so a quiet socket costs a poll nothing. A packet for it
    /// gets a reset while it's parked, so wake it before its packets go in, and before anything
    /// it must send (data, a close, an abort). Its timers (keep-alive, timeout) run only while
    /// it's awake.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn park(&mut self, handle: SocketHandle, parked: bool) {
        let item = match self.sockets[handle.0].inner.as_mut() {
            Some(item) => item,
            None => panic!("handle does not refer to a valid socket"),
        };
        if item.parked == parked {
            return;
        }
        item.parked = parked;
        #[cfg(feature = "alloc")]
        if parked {
            let at = item.awake_at;
            self.unlist(at);
        } else {
            item.awake_at = self.awake.len();
            self.awake.push(handle.0);
        }
    }

    /// TETHER: takes the entry at `at` out of the awake list; the last one moves into its place.
    #[cfg(feature = "alloc")]
    fn unlist(&mut self, at: usize) {
        self.awake.swap_remove(at);
        if let Some(&moved) = self.awake.get(at) {
            if let Some(item) = self.sockets[moved].inner.as_mut() {
                item.awake_at = at;
            }
        }
    }

    /// TETHER: whether the socket is parked (see park).
    pub fn is_parked(&self, handle: SocketHandle) -> bool {
        self.sockets[handle.0].inner.as_ref().is_some_and(|i| i.parked)
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        match self.sockets[handle.0].inner.take() {
            Some(item) => {
                #[cfg(feature = "alloc")]
                if !item.parked {
                    self.unlist(item.awake_at);
                }
                item.socket
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets, parked ones too.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.sockets
            .iter()
            .filter_map(|x| x.inner.as_ref())
            .map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets, parked ones too.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        self.sockets
            .iter_mut()
            .filter_map(|x| x.inner.as_mut())
            .map(|i| (i.meta.handle, &mut i.socket))
    }

    /// Iterate every socket in this set the interface sees: TETHER, not the parked ones.
    #[cfg(feature = "alloc")]
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.awake
            .iter()
            .filter_map(move |&i| self.sockets[i].inner.as_ref())
    }

    /// Iterate every socket in this set the interface sees: TETHER, not the parked ones.
    #[cfg(feature = "alloc")]
    #[allow(unsafe_code)]
    pub(crate) fn items_mut(&mut self) -> impl Iterator<Item = &mut Item<'a>> + '_ {
        let len = self.sockets.len();
        let base = self.sockets.as_mut_ptr();
        self.awake.iter().filter_map(move |&i| {
            assert!(i < len);
            // SAFETY: the awake list holds each index at most once (add, park and remove keep it
            // so), the index is in bounds, and the set stays mutably borrowed while the iterator
            // lives, so the storage can't move and no two items handed out alias.
            unsafe { (*base.add(i)).inner.as_mut() }
        })
    }

    /// Iterate every socket in this set the interface sees: TETHER, not the parked ones.
    #[cfg(not(feature = "alloc"))]
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets
            .iter()
            .filter_map(|x| x.inner.as_ref())
            .filter(|i| !i.parked)
    }

    /// Iterate every socket in this set the interface sees: TETHER, not the parked ones.
    #[cfg(not(feature = "alloc"))]
    pub(crate) fn items_mut(&mut self) -> impl Iterator<Item = &mut Item<'a>> + '_ {
        self.sockets
            .iter_mut()
            .filter_map(|x| x.inner.as_mut())
            .filter(|i| !i.parked)
    }
}

#[cfg(all(test, feature = "socket-tcp", feature = "alloc"))]
mod test {
    use super::*;
    use crate::socket::tcp;

    #[test]
    fn test_park_hides_from_interface() {
        // TETHER: SocketSet::park
        let mut set = SocketSet::new(alloc::vec![]);
        let tcp = || {
            tcp::Socket::new(
                tcp::SocketBuffer::new(alloc::vec![0; 64]),
                tcp::SocketBuffer::new(alloc::vec![0; 64]),
            )
        };
        let a = set.add(tcp());
        let b = set.add(tcp());
        set.park(a, true);
        assert!(set.is_parked(a) && !set.is_parked(b));
        assert_eq!(set.items().count(), 1);
        assert_eq!(set.items_mut().count(), 1);
        assert_eq!(set.iter().count(), 2);
        set.park(a, false);
        assert_eq!(set.items().count(), 2);
        // the awake list follows removals and reuse of slots
        let c = set.add(tcp());
        set.park(b, true);
        set.remove(a);
        assert_eq!(set.items().map(|i| i.meta.handle).collect::<alloc::vec::Vec<_>>(), [c]);
        let d = set.add(tcp()); // a's slot
        assert_eq!(d, a);
        set.park(b, false);
        let mut awake: alloc::vec::Vec<_> = set.items_mut().map(|i| i.meta.handle).collect();
        awake.sort();
        assert_eq!(awake, [a, b, c]);
        set.remove(b); // awake when removed
        set.park(c, true);
        set.park(c, true); // twice is once
        assert_eq!(set.items().map(|i| i.meta.handle).collect::<alloc::vec::Vec<_>>(), [d]);
        set.park(c, false);
        assert_eq!(set.items().count(), 2);
        assert_eq!(set.iter().count(), 2);
    }
}
