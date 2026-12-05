"""Bounded process-local usage response cache and request coalescing."""

from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass, field
from threading import Event, Lock
from time import monotonic
from typing import Any, Callable, Hashable

from huayang_os.credentials import CredentialError


WAIT_SECONDS = 30


@dataclass
class _Flight:
    key: Hashable
    generation: int
    done: Event = field(default_factory=Event)
    result: Any = None
    error: BaseException | None = None


class UsageCache:
    """Share one loader at a time; callers must authenticate before using it.

    Keys must include the complete query scope and pricing revision. Successful
    responses retain their original checked_at; unavailable responses and errors
    never replace cached successes. Invalidation does not cancel an active load.
    """

    def __init__(self, ttl=60, max_entries=8):
        if ttl < 0 or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError('Invalid usage cache limits')
        self.ttl = ttl
        self.max_entries = max_entries
        self._lock = Lock()
        self._entries = OrderedDict()
        self._flight = None
        self._generation = 0

    def get(self, key: Hashable, loader: Callable[[], Any], force=False):
        with self._lock:
            flight = self._flight
            if flight is not None and flight.key == key:
                owner = False
            else:
                cached = self._entries.get(key)
                if not force and cached is not None and monotonic() < cached[0]:
                    self._entries.move_to_end(key)
                    return deepcopy(cached[1])
                if flight is not None:
                    raise CredentialError('模型用量正在查询，请稍后重试', 409)
                flight = _Flight(key, self._generation)
                self._flight = flight
                owner = True

        if not owner:
            if not flight.done.wait(WAIT_SECONDS):
                # Keep the original request active: an unknown outcome is not
                # permission to retry its upstream I/O.
                raise CredentialError('模型用量查询仍在进行，请稍后重试', 409)
            if flight.error is not None:
                raise flight.error
            return deepcopy(flight.result)

        try:
            value = deepcopy(loader())
            with self._lock:
                if (isinstance(value, dict) and value.get('status') in ('ok', 'partial')
                        and flight.generation == self._generation):
                    self._entries[key] = (monotonic() + self.ttl, value)
                    self._entries.move_to_end(key)
                    while len(self._entries) > self.max_entries:
                        self._entries.popitem(last=False)
                flight.result = value
        except BaseException as error:
            flight.error = error
            raise
        finally:
            with self._lock:
                self._flight = None
                flight.done.set()
        return deepcopy(value)

    def invalidate(self):
        """Clear cached responses and prevent the active load from refilling."""
        with self._lock:
            self._generation += 1
            self._entries.clear()
