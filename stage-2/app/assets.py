"""Files served as they are: the dashboard page and the typeface it uses."""
import os

_DIRECTORY = os.path.join(os.path.dirname(__file__), "static")


class Raw:
    """A response body that is not JSON."""

    def __init__(self, content_type, data):
        self.content_type, self.data = content_type, data


def _load(name, content_type):
    with open(os.path.join(_DIRECTORY, name), "rb") as handle:
        return Raw(content_type, handle.read())


ASSETS = {
    "/dashboard": _load("dashboard.html", "text/html; charset=utf-8"),
    "/dashboard/IBMPlexMono-Regular.ttf": _load("IBMPlexMono-Regular.ttf", "font/ttf"),
    "/dashboard/IBMPlexMono-SemiBold.ttf": _load("IBMPlexMono-SemiBold.ttf", "font/ttf"),
}
