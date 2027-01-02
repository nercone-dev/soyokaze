"""Running a server across several worker threads.

:class:`Cluster` is what :meth:`Server.run <soyokaze.api.server.Server.run>`
hands back: the worker threads and the ports they bound.
:meth:`Cluster.cores` is the worker count to reach for when there is no
better number.
"""

import atexit
import itertools
import os
import threading
import time

from types import TracebackType
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Optional, Tuple, Type

from .. import ffi
from ..errors import InvalidError
from ..ffi import library
from ..runtime import Handle, Threads

if TYPE_CHECKING:
    from .server import Shutdown

class Retained:
    """One server's callbacks, and the native count of those still running.

    ``count`` is a ``soyokaze_callback_count_t`` reference, taken once the
    server has started; ``None`` until then, and for a server that never
    started, which never called anything.

    ``kept`` is typed ``Any`` inside: it holds ``CFUNCTYPE`` callback
    objects, whose classes ctypes makes at run time, and the runtime they are
    called on.
    """

    def __init__(self, kept: Tuple[Any, ...]) -> None:
        self.kept: Optional[Tuple[Any, ...]] = kept
        self.count: Optional[int] = None

    def idle(self) -> bool:
        """Whether none of this server's callbacks is queued or running."""
        return self.count is None or library.soyokaze_callback_count_in_flight(self.count) == 0

    def seal(self) -> None:
        """Lets none of this server's callbacks start from now on."""
        if self.count is not None:
            library.soyokaze_callback_count_seal(self.count)

    def release(self) -> None:
        """Lets go of the callbacks and the count."""
        count, self.count = self.count, None
        if count is not None:
            library.soyokaze_callback_count_free(count)
        self.kept = None

class Callbacks:
    """The C callbacks of every server that may still call them.

    ctypes frees the code behind a callback the moment the callback object is
    collected, and a server that calls it after that jumps into freed memory.
    So a server's callbacks — and whatever they are called on — are held
    here from just before the server starts until it can no longer call them,
    which is later than the close that winds it down: a close under a
    deadline gives up on callbacks still running and returns. A retired
    server's entry is let go once the library reports none of *that* server's
    callbacks queued or running, whatever other servers are doing.
    """

    guard: threading.Lock = threading.Lock()
    counter: Iterator[int] = itertools.count()
    live: Dict[int, Retained] = {}
    retired: List[Retained] = []

    @classmethod
    def register(cls, kept: Tuple[Any, ...]) -> int:
        """Holds ``kept`` for a server about to start, returning the token that retires it."""
        with cls.guard:
            token = next(cls.counter)
            cls.live[token] = Retained(kept)
        cls.prune()
        return token

    @classmethod
    def track(cls, token: int, count: Optional[int]) -> None:
        """Attaches the native callback count of the server ``token`` registered.

        Takes ownership of ``count``, which is freed with the entry.
        """
        with cls.guard:
            entry = cls.live.get(token)
            if entry is not None and entry.count is None:
                entry.count = count
                return
        if count is not None:
            library.soyokaze_callback_count_free(count)

    @classmethod
    def retire(cls, token: Optional[int]) -> None:
        """Marks a server as closed, so its callbacks go once none is running."""
        if token is None:
            return
        with cls.guard:
            entry = cls.live.pop(token, None)
            if entry is not None:
                cls.retired.append(entry)
        cls.prune()

    #: Seconds between checks for retired callbacks that were still running.
    interval: float = 0.1
    #: Whether a check is already scheduled.
    scheduled: bool = False

    @classmethod
    def prune(cls) -> None:
        """Lets go of every retired server's callbacks that can no longer run.

        When some still might (a close with a timeout can return while a
        callback runs), a later check is scheduled, so they are released once
        they finish, rather than only when another server happens to start or
        close.
        """
        with cls.guard:
            if not cls.retired:
                return
            released: List[Retained] = []
            waiting: List[Retained] = []
            for entry in cls.retired:
                (released if entry.idle() else waiting).append(entry)
            cls.retired = waiting
            if cls.retired and not cls.scheduled:
                cls.scheduled = True
                timer = threading.Timer(cls.interval, cls.recheck)
                timer.daemon = True
                timer.start()
        # Released outside the guard: letting go of a runtime here may free it.
        for entry in released:
            entry.release()

    @classmethod
    def recheck(cls) -> None:
        """The scheduled check :meth:`prune` sets up while callbacks are running."""
        with cls.guard:
            cls.scheduled = False
        cls.prune()

    #: How long, in seconds, the interpreter's exit waits for callbacks still running.
    patience: float = 1.0

    @classmethod
    def silence(cls) -> None:
        """Stops every server calling into Python, as the interpreter exits.

        A server nobody closed runs on the library's own threads until the
        process ends, and a callback that starts once the interpreter is being
        taken down calls into what is no longer there. So none may start, and
        those running are given :attr:`patience` seconds to return. One that
        takes longer is left as the interpreter leaves any daemon thread.
        """
        deadline = time.monotonic() + cls.patience
        while True:
            # Under the guard, which an entry is taken out of these lists
            # under before its count is freed.
            with cls.guard:
                entries = [*cls.live.values(), *cls.retired]
                for entry in entries:
                    entry.seal()
                waiting = any(not entry.idle() for entry in entries)
            if not waiting or time.monotonic() >= deadline:
                return
            time.sleep(0.005)

    @classmethod
    def renew(cls) -> None:
        """Forgets, in a forked child, the servers left in its parent."""
        cls.guard = threading.Lock()
        cls.live = {}
        cls.retired = []
        cls.scheduled = False

    @classmethod
    def held(cls) -> int:
        """How many servers' callbacks are held, live or retired."""
        with cls.guard:
            return len(cls.live) + len(cls.retired)

os.register_at_fork(after_in_child=Callbacks.renew)
atexit.register(Callbacks.silence)

class Cluster:
    """A server running across several threads, as :meth:`Server.run` returns it.

    Usable as an async context manager, which closes it on the way out.

    :meth:`Server.run`: soyokaze.api.server.Server.run
    """

    def __init__(self, handle: Optional[int], callbacks: Tuple[Any, ...], token: Optional[int] = None) -> None:
        self.native: Handle = Handle(handle, None, "cluster")
        """The cluster, which only :meth:`stop` lets go of; never freed otherwise."""
        self.callbacks: Tuple[Any, ...] = callbacks
        self.token: Optional[int] = token

    @property
    def handle(self) -> Optional[int]:
        """The native pointer, or ``None`` once a :meth:`close` was asked for."""
        return None if self.native.writers else self.native.pointer

    async def __aenter__(self) -> "Cluster":
        return self

    async def __aexit__(self, kind: Optional[Type[BaseException]], value: Optional[BaseException], traceback: Optional[TracebackType]) -> bool:
        await self.close(None)
        return False

    @classmethod
    def cores(cls) -> int:
        """How many threads the machine can run at once, or 1 if that cannot be found."""
        return library.soyokaze_cores()

    @property
    def port(self) -> int:
        """The port the first listener actually bound."""
        return library.soyokaze_cluster_port(self.handle)

    def ports(self) -> List[int]:
        """The port of every bound address."""
        count = library.soyokaze_cluster_address_count(self.handle)
        return [library.soyokaze_cluster_port_at(self.handle, index) for index in range(count)]

    def address(self) -> Optional[str]:
        """The address the first listener bound, or ``None``."""
        addresses = self.addresses()
        return addresses[0] if addresses else None

    def addresses(self) -> List[str]:
        """Every address the cluster bound, as text."""
        count = library.soyokaze_cluster_address_count(self.handle)
        return [library.soyokaze_cluster_address_at(self.handle, index).take().decode() for index in range(count)]

    def workers(self) -> int:
        """How many worker threads are running."""
        return library.soyokaze_cluster_workers(self.handle)

    def signal(self) -> "Shutdown":
        """The signal every worker gives its connections when the cluster
        starts closing; see :meth:`ServerHandle.signal
        <soyokaze.api.server.ServerHandle.signal>`."""
        # Imported here: the server module imports this one.
        from .server import Shutdown

        return Shutdown(library.soyokaze_cluster_signal(self.handle))

    async def close(self, timeout: Optional[float]) -> None:
        """Stops every worker and waits for the threads to finish.

        ``timeout`` is passed to each worker's :meth:`ServerHandle.close
        <soyokaze.api.server.ServerHandle.close>`, bounding how long it waits
        for its connections: ``None`` takes the server's ``shutdown_timeout``
        (30 seconds by default), and zero waits as long as it takes. Leaving
        an ``async with`` block closes with ``None``.

        The wait is made on a thread of its own, so the event loop keeps
        running and a coroutine handler still in flight can finish. Giving up
        on a close that has begun leaves it to finish by itself; one that has
        not is never made, and can be asked for again.
        """
        if not self.native:
            return

        closer = Threads.single()
        try:
            await Handle.offload(lambda: self.stop(timeout), exclusive=self.native, threads=closer)
        except InvalidError:
            # A close already running takes the handle at any moment, after it
            # was looked at above too: this one then has nothing left to do.
            if self.native:
                raise
        finally:
            closer.shutdown(wait=False)

    def stop(self, timeout: Optional[float]) -> None:
        """Closes the cluster on the calling thread, then gives up its callbacks.

        As :meth:`ServerHandle.stop <soyokaze.api.server.ServerHandle.stop>`:
        blocks, so it is made on a worker thread, and the callbacks go only
        once the close has wholly returned.
        """
        if not self.native:
            return

        # Whatever can refuse the timeout does so before the handle is taken.
        wait = ffi.Double.optional(timeout)
        library.soyokaze_cluster_close(self.native.consume(), wait)
        token, self.token = self.token, None
        Callbacks.retire(token)

    def discard(self) -> None:
        """Closes a cluster that nobody received, on the calling thread.

        The counterpart of :meth:`ServerHandle.discard
        <soyokaze.api.server.ServerHandle.discard>`, for :meth:`Server.run`.
        """
        self.stop(None)
