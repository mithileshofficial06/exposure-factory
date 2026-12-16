"""Append-only, fsync'd request journal: every acknowledged response is on disk."""
import json
import os
import threading


class Journal:
    """Records are written under the caller's lock; a syncer thread makes them durable.

    The syncer fsyncs as soon as anything is pending, so an idle journal syncs at once
    and a busy one syncs in batches of whatever arrived during the previous fsync.
    """

    def __init__(self, directory):
        os.makedirs(directory, exist_ok=True)
        self.directory = directory
        self.path = os.path.join(directory, "journal.jsonl")
        self.fd = None
        self.written = 0  # records written so far
        self.synced = 0   # records known to be on disk
        self._changed = threading.Condition()
        self._fd_lock = threading.Lock()  # held while syncing or swapping the file
        threading.Thread(target=self._sync_loop, daemon=True).start()

    def read(self):
        """All complete records; a torn final line (never acknowledged) is cut off."""
        records, good = [], 0
        if os.path.exists(self.path):
            with open(self.path, "rb") as handle:
                data = handle.read()
            for line in data.split(b"\n")[:-1]:
                try:
                    records.append(json.loads(line))
                except ValueError:
                    break
                good += len(line) + 1
            if good != len(data):
                os.truncate(self.path, good)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        return records

    def append(self, record):
        """Write a record; call wait_durable before any response that depends on it."""
        data = (json.dumps(record, separators=(",", ":")) + "\n").encode()
        while data:
            data = data[os.write(self.fd, data):]
        with self._changed:
            self.written += 1
            self._changed.notify_all()

    def wait_durable(self):
        """Block until every record written so far is on disk."""
        target = self.written
        if self.synced >= target:
            return
        with self._changed:
            while self.synced < target:
                self._changed.wait()

    def _sync_loop(self):
        while True:
            with self._changed:
                while self.synced >= self.written:
                    self._changed.wait()
                covered = self.written
            with self._fd_lock:
                os.fsync(self.fd)
            with self._changed:
                self.synced = max(self.synced, covered)
                self._changed.notify_all()

    def restart_with(self, record):
        """Atomically replace the whole journal by a single first record, given as JSON bytes.
        The request body is kept as it came (it was parsed and found valid); line breaks in
        JSON text can only lie between tokens, so they become spaces."""
        temp = self.path + ".new"
        with open(temp, "wb") as handle:
            handle.write(record.replace(b"\n", b" ").replace(b"\r", b" ") + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        with self._fd_lock:
            os.close(self.fd)
            os.replace(temp, self.path)
            self._sync_directory()
            self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND, 0o644)
        with self._changed:
            self.written = self.synced = 0
            self._changed.notify_all()

    def _sync_directory(self):
        try:
            fd = os.open(self.directory, os.O_RDONLY)
        except OSError:  # directories cannot be opened on Windows (dev only)
            return
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
