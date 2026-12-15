"""Version parsing and order, cross-checked against the supplied simulator when it is present."""
import os
import random
import sys
import unittest

from app import versions

REFERENCE = r"D:\Projects\2-In-Progress\dark-factory\reference\starfield-buildathon-2026\challenges\exposure\test"
ALPHABET = {"plain": "0123.", "wren": "012.-+ab", "heron": "01.!ab.rcpostdev", "crane": "012:.-+~abA"}
PIECES = {"heron": ["a", "b", "rc", ".post", ".dev", "!", "."], "crane": ["~", "-", "+", ":", "dfsg", "rc"],
          "wren": ["-", "+", "rc", ".", "alpha", "-1"], "plain": ["."]}


def random_text(ecosystem, rng):
    parts = []
    for _ in range(rng.randint(1, 7)):
        parts.append(rng.choice([str(rng.choice([0, 1, 2, 10, 99, 0, 7])), rng.choice(PIECES[ecosystem]),
                                 rng.choice(ALPHABET[ecosystem])]))
    return "".join(parts)


class VersionTest(unittest.TestCase):
    def test_documented_examples(self):
        order = [("plain", "1.9.0", "1.10.0"), ("wren", "1.4.0-rc.2", "1.4.0"),
                 ("wren", "1.4.0-rc.2", "1.4.0-rc.10"), ("wren", "1.4.0-a", "1.4.0-1"),
                 ("wren", "1.4.0-rc", "1.4.0-rc.1"), ("heron", "2.0.dev0", "2.0a1"),
                 ("heron", "2.0rc1", "2.0"), ("heron", "2.0", "2.0.post1"), ("heron", "9.0", "1!0.1"),
                 ("crane", "1.0~rc1-1", "1.0-1"), ("crane", "1.0", "1.0+dfsg.1"),
                 ("crane", "1.2-3", "2:0.9"), ("crane", "1.0a", "1.0.")]
        for eco, older, newer in order:
            self.assertLess(versions.parse(eco, older), versions.parse(eco, newer), (eco, older, newer))
        same = [("heron", "2.0", "2.0.0"), ("heron", "2.0", "0!2.0"), ("wren", "1.0.0+a", "1.0.0+b"),
                ("crane", "1.2", "0:1.2-0"), ("crane", "1.02", "1.2")]
        for eco, a, b in same:
            self.assertEqual(versions.parse(eco, a), versions.parse(eco, b), (eco, a, b))

    def test_invalid_text(self):
        bad = [("plain", "1.0"), ("plain", "01.0.0"), ("wren", "1.0.0-01"), ("wren", "1.0.0-"), ("wren", "1.0"),
               ("wren", "1.0.0+"), ("heron", "1.0.0.0.0.0"), ("heron", "1.0a"), ("heron", "1.0.post"),
               ("heron", "1.0rc1.post1"), ("crane", "a1"), ("crane", "1-2-3"), ("crane", "01:1"),
               ("crane", "1" * 10), ("plain", "1.0.0" + " " * 70), ("plain", "１.0.0"), ("plain", 5)]
        for eco, text in bad:
            self.assertIsNone(versions.parse(eco, text), (eco, text))

    @unittest.skipUnless(os.path.isdir(REFERENCE), "simulator not available")
    def test_agrees_with_the_simulator(self):
        sys.path.insert(0, REFERENCE)
        import world_2
        rng = random.Random(5)
        for eco in versions.ECOSYSTEMS:
            texts = [random_text(eco, rng) for _ in range(3000)]
            valid = []
            for text in texts:
                mine = versions.parse(eco, text)
                try:
                    ref = world_2.order(eco, text)
                except ValueError:
                    ref = None
                self.assertEqual(mine is None, ref is None, (eco, text))
                if mine is not None:
                    valid.append((mine, ref, text))
            for _ in range(20000):
                a, b = rng.choice(valid), rng.choice(valid)
                self.assertEqual((a[0] > b[0]) - (a[0] < b[0]), (a[1] > b[1]) - (a[1] < b[1]), (eco, a[2], b[2]))


if __name__ == "__main__":
    unittest.main()
