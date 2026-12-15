"""Append-only, fsync'd request journal: every acknowledged response is on disk."""
import json
import os
import threading


class Journal:
    def __init__(self, directory):
        os.makedirs(directory, exist_ok=True)
        self.directory = directory
        self.path = os.path.join(directory, "journal.jsonl")
        self.fd = None
        self.written = 0  # records written so far
        self.synced = 0   # records known to be on disk
        self._sync_lock = threading.Lock()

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
        """Write a record (not yet durable; call sync before any response that depends on it)."""
        data = (json.dumps(record, separators=(",", ":")) + "\n").encode()
        while data:
            data = data[os.write(self.fd, data):]
        self.written += 1

    def sync(self):
        """Make every record written so far durable; concurrent callers share one fsync."""
        target = self.written
        if self.synced >= target:
            return
        with self._sync_lock:
            if self.synced >= target:
                return
            covered = self.written
            os.fsync(self.fd)
            self.synced = covered

    def restart_with(self, record):
        """Atomically replace the whole journal by a single first record."""
        temp = self.path + ".new"
        with open(temp, "wb") as handle:
            handle.write((json.dumps(record, separators=(",", ":")) + "\n").encode())
            handle.flush()
            os.fsync(handle.fileno())
        with self._sync_lock:
            os.close(self.fd)
            os.replace(temp, self.path)
            self._sync_directory()
            self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND, 0o644)
            self.written = self.synced = 0

    def _sync_directory(self):
        try:
            fd = os.open(self.directory, os.O_RDONLY)
        except OSError:  # directories cannot be opened on Windows (dev only)
            return
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
