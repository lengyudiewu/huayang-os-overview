"""Bounded synchronization health; dependency failures do not kill the shell."""
import threading
import time


class SyncWorker:
    def __init__(self, synchronize, *, stamp=None, interval=30, clock=time.time):
        self.synchronize, self.stamp = synchronize, stamp
        self.interval, self.clock = interval, clock
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.thread = None
        self.state = {'state': 'starting', 'last_attempt_at': None,
                      'last_success_at': None, 'failures': 0, 'error_type': None}

    def cycle(self):
        with self.lock:
            self.state['last_attempt_at'] = self.clock()
            self.state['state'] = 'running'
        try:
            if self.stamp is not None:
                self.stamp.touch()
            # Existing reconciliation starts by reading current native state.
            # No model/business-task replay or second consumer is introduced.
            self.synchronize()
        except Exception as exc:
            with self.lock:
                self.state.update(state='degraded', error_type=type(exc).__name__,
                                  failures=self.state['failures'] + 1)
        else:
            with self.lock:
                self.state.update(state='ready', last_success_at=self.clock(),
                                  failures=0, error_type=None)

    def _work(self):
        while not self.stop.is_set():
            self.cycle()
            self.stop.wait(self.interval)

    def start(self):
        if self.thread is not None and self.thread.is_alive():
            return
        self.thread = threading.Thread(target=self._work, name='credential-sync', daemon=True)
        self.thread.start()

    def snapshot(self):
        with self.lock:
            result = dict(self.state)
        result['worker_alive'] = bool(self.thread and self.thread.is_alive())
        if not result['worker_alive']:
            result['state'] = 'stopped' if self.stop.is_set() else 'unavailable'
        elif (result['state'] == 'running' and result['last_attempt_at'] is not None
              and self.clock() - result['last_attempt_at'] > max(90, self.interval * 3)):
            # Expose a blocked call; never start a competing writer/thread.
            result['state'] = 'stalled'
        return result

    def close(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join(timeout=3)
