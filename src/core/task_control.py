"""Cancellable background task control."""

import threading
import time


class TaskControl:
    def __init__(self):
        self._cancel = threading.Event()
        self._running = False
        self.progress = 0
        self.total = 0
        self.message = ""

    def start(self, total=0, message=""):
        self._cancel.clear()
        self._running = True
        self.progress = 0
        self.total = total
        self.message = message

    def update(self, progress=None, message=None, total=None):
        if progress is not None:
            self.progress = progress
        if message is not None:
            self.message = message
        if total is not None:
            self.total = total

    def increment(self, n=1, message=None):
        self.progress += n
        if message is not None:
            self.message = message

    def cancel(self):
        self._cancel.set()

    def is_cancelled(self):
        return self._cancel.is_set()

    def finish(self, message="Done"):
        self._running = False
        self.message = message

    def is_running(self):
        return self._running

    def percent(self):
        if not self.total:
            return 0
        return min(100, int((self.progress / self.total) * 100))
