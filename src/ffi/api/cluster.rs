//! Running a server across worker threads, from C.
//!
//! [`crate::api::cluster`] runs one server on a thread per core, each with a
//! runtime of its own, and hands back a [`Cluster`] to close them all with.
//! The cluster itself is built by `soyokaze_server_run`; what is here is what
//! can be read off one, and the core count a caller sizes its own pools by.
//!
//! [`Cluster`]: crate::api::cluster::Cluster

pub use crate::api::cluster::Cluster;
use crate::ffi::api::server::CallbackCount;

/// A cluster as `soyokaze_server_run` hands it out: the core [`Cluster`] and
/// the count of its callbacks.
pub struct CountedCluster {
    /// The workers.
    pub cluster: Cluster,
    /// How many of their callbacks are queued or running.
    pub callbacks: std::sync::Arc<CallbackCount>,
}

/// A reference to the count of `cluster`'s callbacks, which stays valid after
/// the cluster is closed. Freed with `soyokaze_callback_count_free`; null
/// when `cluster` is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cluster_callbacks(cluster: Option<&CountedCluster>) -> *mut CallbackCount {
    crate::ffi::Guard::run(move || {
        cluster.map_or(std::ptr::null_mut(), |cluster| CallbackCount::into_raw(&cluster.callbacks))
    })
}

/// How many cores the machine reports, which is how many workers a cluster
/// takes when it is not told otherwise.
///
/// Never zero: a machine that reports nothing is treated as having one.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cores() -> u32 {
    crate::ffi::Guard::run(move || {
        Cluster::cores() as u32
    })
}

/// How many worker threads the cluster is running.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cluster_workers(cluster: Option<&CountedCluster>) -> u32 {
    crate::ffi::Guard::run(move || {
        cluster.map_or(0, |cluster| cluster.cluster.workers() as u32)
    })
}

/// How many addresses the cluster is listening on.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cluster_address_count(cluster: Option<&CountedCluster>) -> usize {
    crate::ffi::Guard::run(move || {
        cluster.map_or(0, |cluster| cluster.cluster.addresses().len())
    })
}

/// The port of the first address, or zero when there is none.
///
/// What a caller that bound port zero reads back to learn which port the
/// operating system picked.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cluster_port(cluster: Option<&CountedCluster>) -> u16 {
    crate::ffi::Guard::run(move || {
        cluster.and_then(|cluster| cluster.cluster.address()).map_or(0, |address| address.port())
    })
}

/// The port of the address at `index`, or zero past the end.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cluster_port_at(cluster: Option<&CountedCluster>, index: usize) -> u16 {
    crate::ffi::Guard::run(move || {
        cluster.and_then(|cluster| cluster.cluster.addresses().get(index)).map_or(0, |address| address.port())
    })
}

/// The address at `index` as text, owned by the caller.
///
/// An empty buffer with a null pointer means there is no address there.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cluster_address_at(cluster: Option<&CountedCluster>, index: usize) -> crate::ffi::Buffer {
    crate::ffi::Guard::run(move || {
        match cluster.and_then(|cluster| cluster.cluster.addresses().get(index)) {
            Some(address) => crate::ffi::Buffer::new(address.to_string().into_bytes()),
            None => crate::ffi::Buffer::EMPTY,
        }
    })
}

/// The signal raised when the cluster starts closing: [`Cluster::signal`],
/// freed with `soyokaze_shutdown_free`. Null when `cluster` is.
#[unsafe(no_mangle)]
pub extern "C" fn soyokaze_cluster_signal(cluster: Option<&CountedCluster>) -> *mut crate::api::server::Shutdown {
    crate::ffi::Guard::run(move || {
        cluster.map_or(std::ptr::null_mut(), |cluster| Box::into_raw(Box::new(cluster.cluster.signal())))
    })
}

/// Closes every worker and waits for them to finish.
///
/// Consumes `cluster`, which must not be used again. `timeout` is read as
/// `soyokaze_server_handle_close` reads it: zero takes the server's
/// `shutdown_timeout`, and a negative value waits as long as it takes. Under
/// a timeout callbacks may still be running when this returns, but none
/// starts afterwards; [`soyokaze_cluster_callbacks`], taken first, says when
/// they are done. An observer that blocks holds its worker, and this call,
/// for as long as it does.
///
/// # Safety
///
/// `cluster` must come from `soyokaze_server_run` and not have been closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soyokaze_cluster_close(cluster: *mut CountedCluster, timeout: f64) {
    crate::ffi::Guard::run(move || {
        if cluster.is_null() {
            return;
        }

        // SAFETY: `cluster` is not null, and the caller promises it is a live
        // handle from `Box::into_raw`, which it hands over here.
        let CountedCluster { cluster, callbacks } = *unsafe { Box::from_raw(cluster) };
        cluster.close(crate::ffi::Double::optional(timeout));
        callbacks.seal();
    })
}
