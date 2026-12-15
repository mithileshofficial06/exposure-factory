"""Requirements between the packages a deployment runs."""
from .packages import split_key, sort_key


def inside(version, low, high):
    return (low is None or version >= low) and (high is None or version < high)


def tops(running, needs):
    """For each package key of `running` ({key: version}), the names of the top-level packages
    that reach it. `needs(key, version)` lists what that release requires as (key, low, high);
    a requirement is an edge whether or not it holds, and only edges between running packages count."""
    edges = {key: [dep for dep, _, _ in needs(key, version) if dep in running]
             for key, version in running.items()}
    required = {dep for found in edges.values() for dep in found}
    via = {key: set() for key in running}
    for top in sorted(set(running) - required, key=sort_key):
        seen, stack = set(), [top]
        while stack:
            key = stack.pop()
            if key not in seen:
                seen.add(key)
                via[key].add(split_key(top)[1])
                stack.extend(edges[key])
    return {key: sorted(names) for key, names in via.items()}
