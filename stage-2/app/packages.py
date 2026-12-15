"""A package is its ecosystem and its name; inside the service it is the key "ecosystem/name"."""


def package_key(ecosystem, package):
    return ecosystem + "/" + package


def split_key(key):
    ecosystem, _, package = key.partition("/")
    return ecosystem, package


def sort_key(key):
    """Order of a deployment's packages: ecosystem name, then package name."""
    return split_key(key)
