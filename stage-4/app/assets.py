"""Files served as they are: the dashboard page and the typeface it uses."""
import os

_DIRECTORY = os.path.join(os.path.dirname(__file__), "static")


class Raw:
    """A response body that is not built from a Python value: one piece of bytes or a list of them."""

    def __init__(self, content_type, data):
        self.content_type = content_type
        self.chunks = [data] if isinstance(data, bytes) else data
        self.length = sum(len(chunk) for chunk in self.chunks)

    @property
    def data(self):
        return b"".join(self.chunks)


def _load(name, content_type):
    with open(os.path.join(_DIRECTORY, name), "rb") as handle:
        return Raw(content_type, handle.read())


ASSETS = {
    "/dashboard": _load("dashboard.html", "text/html; charset=utf-8"),
    "/dashboard/IBMPlexMono-Regular.ttf": _load("IBMPlexMono-Regular.ttf", "font/ttf"),
    "/dashboard/IBMPlexMono-SemiBold.ttf": _load("IBMPlexMono-SemiBold.ttf", "font/ttf"),
}
