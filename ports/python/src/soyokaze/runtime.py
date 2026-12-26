"""The two runtimes an awaited call crosses.

The crate's own surface is async, and it reaches Python through a C ABI that
is not: every symbol that waits waits on the calling thread. The bindings are
async all the same, and this module is where the two sides meet.

A :class:`Runtime` is the crate's half — the tokio runtime the library drives
its own work on, the accept loops most of all. Asyncio's event loop is the
caller's half. :meth:`Threads.offload` joins them: it makes the blocking call on one
of :class:`Threads`, and hands the event loop back until it returns, so
nothing else awaiting is held up. That is sound because ctypes releases the
GIL for the length of a foreign call, so a thread waiting on the library
holds nothing Python needs.

:class:`Handle` is what makes that safe for a call that works on a native
handle. The library frees a handle the moment it is asked to, and a call that
changes one must have it to itself, so a handle that a worker thread is still
using cannot simply be freed by a garbage collector on another, nor used by a
second call at the same time. :meth:`Handle.offload` counts every call in
flight on the handles it uses, lines the calls that change a handle up one
behind another, and leaves the free to whichever call finishes last.

:meth:`Runtime.resolved` is the same seam the other way round, for a handler the
library calls rather than a call the caller makes: the library hands a
request to a callback on one of its own threads, and a handler written as a
coroutine has to be run on the caller's event loop and waited for there.

One default runtime and one default pool serve the whole process unless a
call is handed another, so most code never touches this module.

Cancelling the task that awaits a call on a connection or a WebSocket
interrupts the call: it gives up, and the connection is left fit only to be
closed, since it may have stopped partway through a message. A call that
works on no connection — a :meth:`Client.send <soyokaze.api.client.Client.send>`
or a body being read — runs on until the library returns, and only the
waiting stops; the objects it uses are kept alive until then.

None of this survives ``os.fork``: a child has the parent's memory but none of
its threads. The child is given a shared runtime and a shared pool of its own
the first time it needs them, and every :class:`Handle` it inherited refuses
its calls with :class:`InvalidError` rather than wait for threads that are not
there. Make a new :class:`Client <soyokaze.api.client.Client>` or
:class:`Server <soyokaze.api.server.Server>` in the child.
"""

import asyncio
import builtins
import concurrent.futures
import contextlib
import functools
import inspect
import os
import threading

from typing import Any, Awaitable, Callable, ClassVar, Iterator, List, Optional, Sequence, Set, Tuple, Type, TypeVar, cast

from .errors import InvalidError, RuntimeError
from .ffi import library

T = TypeVar("T")
S = TypeVar("S", bound="Serialized")

GUARD: threading.Lock = threading.Lock()
"""Guards building the shared runtime and the shared pool.

Either is built on first use, and first use can be two threads at once — a
caller awaiting from more than one event loop, most of all. Without this, both
would be built and one thrown away: a whole tokio runtime, or a thread pool,
started and then left to a garbage collector.
"""

class Handle:
    """A native handle, shared between the caller's thread and the worker threads.

    Holds the pointer and the call that frees it, and keeps three promises
    the C ABI asks of its caller:

    - A handle is never freed while a call on it is in flight.
      :meth:`release` — what an owner calls when it lets go — frees at once
      when nothing is using the handle, and otherwise leaves the free to the
      last call to finish.
    - A call that changes a handle has it to itself. Each such call is given
      a ticket when it is asked for and waits in :meth:`turn` until every
      ticket before it has finished, so they run one after another in the
      order they were asked for; an ordinary synchronous use through
      :meth:`peek` is refused while one is queued or running rather than
      racing it.
    - A handle that has been handed to a consuming call is never used again:
      :meth:`take` and :meth:`consume` detach the pointer, after which every
      use is refused with :class:`InvalidError`.

    ``free`` is called with the pointer, on whichever thread lets go last.
    """

    def __init__(self, pointer: Optional[int], free: Optional[Callable[[int], object]] = None, name: str = "handle") -> None:
        self.pointer: Optional[int] = pointer if pointer else None
        self.free: Optional[Callable[[int], object]] = free
        self.name: str = name
        self.guard: threading.Lock = threading.Lock()
        """Guards the fields below. Held only for as long as it takes to read or change them."""
        self.served: threading.Condition = threading.Condition(threading.Lock())
        """Guards the tickets below, and wakes the calls waiting their turn."""
        self.issued: int = 0
        """The ticket the next call that changes the handle is given."""
        self.serving: int = 0
        """The ticket whose turn it is."""
        self.finished: Set[int] = set()
        """Tickets past :attr:`serving` that are already done with, and are skipped."""
        self.uses: int = 0
        """How many calls hold the handle, queued or running."""
        self.writers: int = 0
        """How many of those change it."""
        self.dropped: bool = False
        """Whether the owner has let go, so the last use frees it."""

        self.made: int = Handle.generation
        """The :attr:`generation` the handle was made in."""

    generation: ClassVar[int] = 0
    """How many forks lie between the first process and this one."""

    def inherited(self) -> bool:
        """Whether the handle was made by a process this one was forked from.

        Its locks may then be held by threads that no longer exist, so this
        is asked before any is taken.
        """
        return self.made != Handle.generation

    def own(self) -> None:
        """Raises :class:`InvalidError` for a handle that was :meth:`inherited`."""
        if self.inherited():
            raise InvalidError(f"the {self.name} belongs to the process this one was forked from")

    def __bool__(self) -> bool:
        return self.pointer is not None and not self.dropped

    def reserve(self, exclusive: bool) -> Optional[int]:
        """Counts one more call on the handle, which :meth:`settle` uncounts.

        Made on the caller's thread before the call is queued, so the handle
        is held from the moment a call is asked for, not from the moment a
        worker gets round to it. A call that changes the handle is given its
        ticket for :meth:`turn` here, which every such call must then hand to
        :meth:`finish` exactly once, whether or not it ever ran.
        """
        self.own()
        with self.guard:
            if self.pointer is None or self.dropped:
                raise InvalidError(f"the {self.name} was already consumed or closed")
            self.uses += 1
            if not exclusive:
                return None
            self.writers += 1

        with self.served:
            ticket, self.issued = self.issued, self.issued + 1
        return ticket

    @contextlib.contextmanager
    def turn(self, ticket: int) -> Iterator[None]:
        """Waits until every ticket before ``ticket`` is finished, then holds the handle.

        The ticket is finished on the way out.
        """
        try:
            with self.served:
                while self.serving != ticket:
                    self.served.wait()
            yield
        finally:
            self.finish(ticket)

    def finish(self, ticket: int) -> None:
        """Marks ``ticket`` done with, letting the next waiting call take its turn."""
        with self.served:
            self.finished.add(ticket)
            while self.serving in self.finished:
                self.finished.remove(self.serving)
                self.serving += 1
            self.served.notify_all()

    def settle(self, exclusive: bool) -> None:
        """Uncounts a call :meth:`reserve` counted, freeing the handle if it was the last."""
        with self.guard:
            self.uses -= 1
            if exclusive:
                self.writers -= 1
            pointer = self.detach_idle()
        self.dispose(pointer)

    def current(self) -> int:
        """The pointer, for a call that holds the handle through :meth:`reserve`.

        Raises :class:`InvalidError` when a call queued ahead of this one
        consumed the handle.
        """
        pointer = self.pointer
        if pointer is None:
            raise InvalidError(f"the {self.name} was already consumed")
        return pointer

    def consume(self) -> int:
        """The pointer, detached, for a call that holds the handle and consumes it."""
        with self.guard:
            pointer, self.pointer = self.pointer, None
        if pointer is None:
            raise InvalidError(f"the {self.name} was already consumed")
        return pointer

    def peek(self) -> int:
        """The pointer, for a synchronous call made on the caller's own thread.

        Refused with :class:`InvalidError` while a call that changes the
        handle is queued or running, since the two would race.
        """
        self.own()
        with self.guard:
            if self.pointer is None or self.dropped:
                raise InvalidError(f"the {self.name} was already consumed or closed")
            if self.writers:
                raise InvalidError(f"the {self.name} is in use by a call still running")
            return self.pointer

    def take(self) -> int:
        """Detaches the pointer for a consuming call made by the caller.

        Refused while any call on the handle is queued or running.
        """
        self.own()
        with self.guard:
            if self.pointer is None or self.dropped:
                raise InvalidError(f"the {self.name} was already consumed")
            if self.uses:
                raise InvalidError(f"the {self.name} is in use by a call still running")
            pointer, self.pointer = self.pointer, None
            return pointer

    def release(self) -> object:
        """Lets go of the handle: frees it now if nothing is using it, or once the last call finishes.

        Returns what ``free`` returned when the free was made here, and
        ``None`` otherwise. An :meth:`inherited` handle is let go of without
        being freed, since what freeing it would wait for is in another
        process.
        """
        if self.inherited():
            return None
        with self.guard:
            self.dropped = True
            pointer = self.detach_idle()
        return self.dispose(pointer)

    def interrupt(self, call: Callable[[int], object]) -> None:
        """Makes ``call`` on the pointer even while another call holds the handle.

        For the one kind of call the C ABI lets run alongside another, an
        ``_interrupt``. The pointer is read and used under :attr:`guard`, so
        it cannot be freed in between.
        """
        if self.inherited():
            return
        with self.guard:
            if self.pointer is not None:
                call(self.pointer)

    def detach_idle(self) -> Optional[int]:
        """The pointer, detached, when the owner has let go and nothing uses it.

        Called with :attr:`guard` held.
        """
        if self.dropped and self.uses == 0 and self.pointer is not None:
            pointer, self.pointer = self.pointer, None
            return pointer
        return None

    def dispose(self, pointer: Optional[int]) -> object:
        """Frees a pointer :meth:`detach_idle` detached, if it detached one."""
        if pointer is None or self.free is None:
            return None
        return self.free(pointer)

    @classmethod
    async def offload(cls, call: Callable[[], T], exclusive: Optional["Handle"] = None, shared: Sequence["Handle"] = (), owned: Sequence["Handle"] = (), interrupt: Optional[Callable[[int], object]] = None, abandon: Optional[Callable[[T], object]] = None, changed: Sequence["Handle"] = (), unstarted: Optional[Callable[[], object]] = None, flag: Optional["Handle"] = None, threads: Optional[concurrent.futures.ThreadPoolExecutor] = None) -> T:
        """Awaits ``call`` on a worker thread, holding the handles it uses.

        ``exclusive`` is the handle the call changes, which it has to itself;
        ``changed`` are any others it changes, held to itself the same way
        but never interrupted; ``shared`` are the ones it only reads, or that
        the library lets many calls use at once, a runtime most of all. Turns
        on several handles cannot deadlock: tickets are issued here, on the
        event loop, so every handle orders its calls the same way. Every one is held from now
        until the call has returned, so none can be freed under it. ``call``
        reads each pointer with :meth:`current` (or :meth:`consume`) once it
        runs, since a call queued ahead of it may have consumed one.

        ``owned`` are handles that belong to this call alone, such as a
        message it is to consume; each is released once the call is over,
        which frees it unless the call consumed it.

        When the awaiting task is cancelled, a call that has not started yet
        never starts, and one that is running is made to give up through
        ``interrupt`` on ``exclusive`` when one was given. A call that
        consumes ``exclusive`` leaves nothing there to interrupt, so ``flag``
        is then the handle ``interrupt`` is made on instead.

        ``threads`` are the workers to make the call on, :class:`Threads`
        unless given.

        A call that runs to completion all the same has nobody left to hand
        its result to. So a call that produces a native handle wraps it in
        its owning object before returning — never returns a bare pointer —
        and an unclaimed wrapper frees the handle when it is collected. A
        result that must be shut down rather than merely freed (a running
        server) is handed to ``abandon`` instead, on a worker thread, since
        shutting it down may wait. A call given up on before it started is
        never made, and ``unstarted`` is called instead, on the event loop, to
        undo whatever was set up for it.
        """
        writers: List[Handle] = ([exclusive] if exclusive is not None else []) + list(changed)
        uses: List[Tuple[Handle, bool]] = [(handle, False) for handle in shared] + [(handle, True) for handle in writers]

        reserved: List[Tuple[Handle, bool]] = []
        tickets: List[Tuple[Handle, int]] = []

        def settle() -> None:
            for handle, writes in reserved:
                handle.settle(writes)
            for handle in owned:
                handle.release()

        def forfeit() -> None:
            for handle, issued in tickets:
                handle.finish(issued)

        try:
            for handle, writes in uses:
                issued = handle.reserve(writes)
                reserved.append((handle, writes))
                if issued is not None:
                    tickets.append((handle, issued))
        except BaseException:
            forfeit()
            settle()
            raise

        state = threading.Lock()
        progress: List[str] = ["queued"]

        def work() -> Optional[T]:
            try:
                with contextlib.ExitStack() as turns:
                    # In the order the tickets were issued, the same for
                    # every call, so no two calls wait on each other.
                    for handle, issued in tickets:
                        turns.enter_context(handle.turn(issued))
                    with state:
                        if progress[0] == "abandoned":
                            return None
                        progress[0] = "running"
                    try:
                        return call()
                    finally:
                        with state:
                            progress[0] = "done"
            finally:
                settle()

        try:
            future = (threads if threads is not None else Threads.default()).submit(work)
        except BaseException:
            forfeit()
            settle()
            raise

        waited = asyncio.wrap_future(future)
        waited.add_done_callback(Handle.retrieved)

        try:
            return cast(T, await asyncio.shield(waited))
        except asyncio.CancelledError:
            never = False
            with state:
                if progress[0] == "queued":
                    progress[0] = "abandoned"
                    never = True
                elif progress[0] == "running" and exclusive is not None and interrupt is not None:
                    (flag if flag is not None else exclusive).interrupt(interrupt)
            if never and unstarted is not None:
                unstarted()
            if abandon is not None:

                def unclaimed(finished: "asyncio.Future[Optional[T]]") -> None:
                    # Read once the call is over, so `progress` is final: a
                    # call that never started produced nothing.
                    if progress[0] == "done" and not finished.cancelled() and finished.exception() is None:
                        Handle.discard(abandon, finished.result())

                waited.add_done_callback(unclaimed)
            # The exception keeps this frame alive for as long as the
            # cancelled task is kept, so the frame lets go of the futures:
            # a result nobody claims is then freed as soon as it arrives.
            del waited, future
            raise

    @classmethod
    def discard(cls, abandon: Callable[[T], object], result: Optional[T]) -> None:
        """Hands the result of a call nobody awaits any more to ``abandon``, on a worker thread.

        Called on the event loop's thread, which ``abandon`` may not block.
        During interpreter shutdown, when no work can be submitted, the
        result is left to be collected.
        """
        if result is None:
            return
        try:
            Threads.default().submit(abandon, result)
        except builtins.RuntimeError:
            pass

    @classmethod
    def retrieved(cls, future: "asyncio.Future[T]") -> None:
        """Reads a finished future's outcome, so one nobody awaits any more is not reported as lost."""
        if not future.cancelled():
            future.exception()

class Runtime:
    """A multi-threaded runtime, the crate's half of an awaited call.

    Work a call leaves running — a server's accept loops, most of all —
    keeps running on it after the call returns, so a runtime must outlive
    whatever it was used to start. Every object that runs calls on it holds
    it, so it is not released while any of them is still alive.
    """

    def __init__(self, workers: int = 0, blocking_threads: int = 0) -> None:
        """Builds a runtime with ``workers`` threads, or one per core when zero.

        ``blocking_threads`` is the most threads it starts for work that
        blocks, 512 when zero. Every call of a server's handler holds one
        until it returns, a coroutine's included and a WebSocket's for as long
        as it lives, and files are read and names resolved on them. One in
        eight is kept from handlers, so 448 of 512 calls run at once and the
        next one waits.
        """
        pointer = library.soyokaze_runtime_new_with(workers, blocking_threads)
        if not pointer:
            raise RuntimeError("the runtime could not be built")
        self.native: Handle = Handle(pointer, Runtime.dispose, "runtime")

    @property
    def handle(self) -> Optional[int]:
        """The native pointer, or ``None`` once the runtime is released."""
        return self.native.pointer

    @classmethod
    def dispose(cls, pointer: int) -> Optional[threading.Thread]:
        """Frees a native runtime on a thread of its own, and returns that thread.

        Freeing a runtime waits for the work still on it, and that work can be
        a server callback waiting for the event loop — so freeing it on the
        loop's thread, which is where a garbage collector is most likely to
        let go of one, would wait forever. A thread of its own waits for
        nothing anybody else needs. During interpreter shutdown, when no new
        thread can be started, it is freed where it stands.
        """
        try:
            thread = threading.Thread(target=library.soyokaze_runtime_free, args=(pointer,), name="soyokaze-runtime-free", daemon=True)
            thread.start()
        except BaseException:
            library.soyokaze_runtime_free(pointer)
            return None
        return thread

    def close(self) -> None:
        """Releases the runtime, waiting for the work still on it to finish.

        A call still running on it holds it, and the release is then left to
        the last such call. The wait is skipped on a thread that is running
        an event loop, since the work being waited for may be a handler that
        needs that very loop.
        """
        thread = self.native.release()
        if not isinstance(thread, threading.Thread):
            return

        try:
            asyncio.get_running_loop()
        except builtins.RuntimeError:
            thread.join()

    def __del__(self) -> None:
        native = getattr(self, "native", None)
        if native is not None:
            native.release()

    shared: Optional["Runtime"] = None

    @classmethod
    def default(cls) -> "Runtime":
        """The runtime used when a call is not handed one, built on first use."""
        if cls.shared is None:
            with GUARD:
                if cls.shared is None:
                    cls.shared = cls()
        return cls.shared

    @classmethod
    def resolved(cls, value: object, loop: asyncio.AbstractEventLoop) -> object:
        """What a handler produced, waiting for it on ``loop`` when it is awaitable.

        The mirror of :meth:`Threads.offload`, for the calls the library makes
        on this runtime's threads rather than the ones it takes. A handler
        runs on one of the library's own threads, which is not where a
        coroutine may be awaited, so a coroutine is handed to the caller's
        event loop and this thread waits for the answer. A plain callable's
        return value is passed straight back and never reaches the loop at
        all.
        """
        if not inspect.isawaitable(value):
            return value

        awaitable: Awaitable[object] = value

        async def awaited() -> object:
            return await awaitable

        return asyncio.run_coroutine_threadsafe(awaited(), loop).result()

class Threads:
    """The worker threads the blocking library calls are made on.

    A call that waits holds a thread for as long as it waits — a WebSocket
    with nothing to read holds one until a frame arrives — so the ceiling is
    on how many calls may be in flight at once, not on how much work the
    machine will do. Threads are created as they are needed and reused, so a
    caller that awaits one call at a time only ever has one.

    The interpreter joins these threads on the way out, so a call still
    waiting keeps the process alive until it gives up. The timeouts in
    :class:`Limits` are what bound that, and a caller that has turned one off
    — a zero waits forever — should close what it opened, or call
    :meth:`close` with ``wait=False``, rather than leave the exit to them.

    :class:`Limits`: soyokaze.types.Limits
    """

    WORKERS: ClassVar[int] = 1024
    """How many calls may be waiting at once before further ones queue."""

    shared: Optional[concurrent.futures.ThreadPoolExecutor] = None

    @classmethod
    def default(cls) -> concurrent.futures.ThreadPoolExecutor:
        """The pool used when a call is not handed one, built on first use."""
        if cls.shared is None:
            with GUARD:
                if cls.shared is None:
                    cls.shared = concurrent.futures.ThreadPoolExecutor(max_workers=cls.WORKERS, thread_name_prefix="soyokaze")
        return cls.shared

    @classmethod
    def single(cls) -> concurrent.futures.ThreadPoolExecutor:
        """A thread for one call that must not wait for the shared pool.

        Closing a server is one: the calls holding the pool may be waiting
        for that very close. The caller shuts it down, without waiting, once
        the call is submitted.
        """
        return concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="soyokaze-close")

    @classmethod
    def configure(cls, workers: int) -> concurrent.futures.ThreadPoolExecutor:
        """Builds the shared pool with ``workers`` threads instead of :data:`WORKERS`.

        Call this before the first awaited call; a pool that is already
        serving calls is left alone, since the calls on it are still waiting.
        """
        with GUARD:
            if cls.shared is not None:
                raise RuntimeError("the shared pool is already in use")
            cls.shared = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="soyokaze")
            return cls.shared

    @classmethod
    def close(cls, wait: bool = True) -> None:
        """Releases the shared pool, waiting for the calls on it by default."""
        with GUARD:
            pool, cls.shared = cls.shared, None

        if pool is not None:
            pool.shutdown(wait=wait)

    @classmethod
    async def offload(cls, call: Callable[..., T], *arguments: object) -> T:
        """Awaits a blocking library call, made on one of these threads.

        The event loop is handed back for as long as the call waits, so the
        rest of the program runs while a request is in flight. Whatever the
        call raises is raised here, and whatever it returns is returned here.

        This holds no handle: a call on a native handle goes through
        :meth:`Handle.offload` instead, which keeps the handle alive and to
        itself until the call returns.
        """
        return await asyncio.get_running_loop().run_in_executor(cls.default(), call, *arguments)

class Serialized:
    """An object over a native handle that one call uses at a time.

    The library asks that a call which changes a handle have it to itself,
    and ctypes releases the GIL for the length of every call, so two threads
    sharing an encoder, say, would otherwise change it at once and corrupt
    it. Every method and property a subclass defines takes :attr:`lock`; the
    lock is reentrant, since they use each other. Classes whose calls wait on
    a peer use :class:`Handle` instead, which orders calls without blocking
    the event loop.
    """

    lock: threading.RLock

    # Any: whatever the subclass's own constructor takes.
    def __new__(cls: Type[S], *arguments: Any, **options: Any) -> S:
        serialized = super().__new__(cls)
        serialized.lock = threading.RLock()
        return serialized

    def __init_subclass__(cls, **options: Any) -> None:
        # Any: ``options`` are whatever class keywords a base takes.
        super().__init_subclass__(**options)
        for name, member in list(vars(cls).items()):
            # Nothing else can be using an object being made or collected. A
            # comparison reads each side under its own lock, one after the
            # other: holding both would let `a == b` and `b == a` wait for
            # each other.
            if name in ("__new__", "__init__", "__del__", "__eq__", "__lt__"):
                continue
            if inspect.isfunction(member):
                setattr(cls, name, Serialized.locked(member))
            elif isinstance(member, property):
                read, write, remove = [None if accessor is None else Serialized.locked(accessor) for accessor in (member.fget, member.fset, member.fdel)]
                setattr(cls, name, property(read, write, remove, member.__doc__))

    @staticmethod
    def locked(method: Callable[..., T]) -> Callable[..., T]:
        """``method``, made with its object's :attr:`lock` held."""

        @functools.wraps(method)
        def call(self: "Serialized", *arguments: Any, **options: Any) -> T:
            # Any: whatever ``method`` takes.
            with self.lock:
                return method(self, *arguments, **options)

        return call

class Forked:
    """What a child process made by ``os.fork`` does with what it inherited."""

    @classmethod
    def renew(cls) -> None:
        """Gives the child a runtime and a pool of its own, on first use.

        The generation goes first, so that letting go of the inherited ones
        frees nothing: their threads are in the parent.
        """
        global GUARD
        Handle.generation += 1
        GUARD = threading.Lock()
        Runtime.shared = None
        Threads.shared = None

os.register_at_fork(after_in_child=Forked.renew)
