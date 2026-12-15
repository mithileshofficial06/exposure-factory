"""A first-come-first-served lock: a waiting request is never overtaken indefinitely."""
import collections
import threading


class FairLock:
    def __init__(self):
        self._guard = threading.Lock()
        self._waiting = collections.deque()
        self._held = False

    def acquire(self):
        with self._guard:
            if not self._held:
                self._held = True
                return
            ticket = threading.Lock()
            ticket.acquire()
            self._waiting.append(ticket)
        ticket.acquire()  # released by the previous holder, who passes the lock on

    def release(self):
        with self._guard:
            if self._waiting:
                self._waiting.popleft().release()
            else:
                self._held = False

    def __enter__(self):
        self.acquire()

    def __exit__(self, *exc):
        self.release()
