"""Small rules of the job shared by the model and the planner."""


def fix_window(severity):
    """Days from the opening of an exposure to its fix-by day (§9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def in_ranges(version, ranges):
    for low, high in ranges:
        if (low is None or version >= low) and (high is None or version < high):
            return True
    return False
