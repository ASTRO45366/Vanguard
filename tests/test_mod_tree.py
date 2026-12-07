"""Activity log results: three buckets (high priority, low priority, safe) that fold open and closed
like a file tree, and a log that can't be edited."""
import os
import types
import unittest

from test_vanguard import scanner


class FakeText:
    """Just enough of Tk's Text widget: tagged characters, marks with gravity, numeric indexes,
    and elide with Tk's tag priority (the most recently created tag that sets elide decides;
    "" means not set). Tk always keeps one newline at the very end; "end" inserts go before it."""

    def __init__(self):
        self.chars, self.marks, self.order, self.opts, self.binds = [("\n", ())], {}, [], {}, {}

    def _idx(self, index):
        index = str(index)
        base, plus, extra = index.partition("+")
        if base == "end":
            pos = len(self.chars)
        elif base == "end-1c":
            pos = len(self.chars) - 1
        elif base.isdigit():
            pos = int(base)
        else:
            pos = self.marks[base][0]
        return min(len(self.chars), pos + (int(extra[:-1]) if plus else 0))

    def index(self, index):
        return str(self._idx(index))

    def compare(self, a, op, b):
        return {"==": self._idx(a) == self._idx(b)}[op]

    def insert(self, index, text, tags=()):
        pos = len(self.chars) - 1 if index == "end" else self._idx(index)
        for name, (mpos, gravity) in self.marks.items():
            if mpos > pos or (mpos == pos and gravity == "right"):
                self.marks[name] = (mpos + len(text), gravity)
        self.chars[pos:pos] = [(c, tuple(tags)) for c in text]

    def delete(self, start, end=None):
        a = self._idx(start)
        b = self._idx(end) if end is not None else a + 1
        del self.chars[a:b]
        for name, (mpos, gravity) in self.marks.items():
            if mpos > a:
                self.marks[name] = (max(a, mpos - (b - a)), gravity)

    def mark_set(self, name, index):
        gravity = self.marks.get(name, (0, "right"))[1]
        self.marks[name] = (self._idx(index), gravity)

    def mark_gravity(self, name, gravity):
        self.marks[name] = (self.marks[name][0], gravity)

    def tag_configure(self, tag, **opts):
        if tag not in self.order:
            self.order.append(tag)
        self.opts.setdefault(tag, {}).update(opts)

    tag_config = tag_configure

    def tag_bind(self, tag, event, func):
        self.binds[(tag, event)] = func

    def tag_names(self, index):
        return self.chars[self._idx(index)][1]

    def configure(self, **kw):
        pass

    def see(self, index):
        pass

    def visible(self):
        out = []
        for c, tags in self.chars:
            ranked = sorted((t for t in tags if self.opts.get(t, {}).get("elide", "") != ""), key=self.order.index)
            if not ranked or not self.opts[ranked[-1]]["elide"]:
                out.append(c)
        return "".join(out)

    def everything(self):
        return "".join(c for c, _ in self.chars)

    def click(self, text):
        start = self.everything().index(text)
        head = next(t for t in self.chars[start][1] if t.endswith("_head"))
        self.binds[(head, "<Button-1>")](None)


def gui_with(fake):
    gui = object.__new__(scanner.ModernAntiCheat)
    gui.console = types.SimpleNamespace(_textbox=fake, insert=fake.insert, see=fake.see)
    gui.after = lambda delay, func, *args: func(*args)
    return gui


class BucketTests(unittest.TestCase):
    def results(self):
        files = {"root/~mods/cheat_P.pak": {"verdict": "VIOLATION", "reasons": [("Hitbox Modification", "body 154% bigger")]},
                 "root/~mods/skin_P.pak": {"verdict": "CLEAN", "reasons": [], "notes": [("Hitbox Shape Changed", "4 -> 17")]},
                 "root/~mods/plain_P.pak": {"verdict": "CLEAN", "reasons": []},
                 "root/~mods/a/same_P.pak": {"verdict": "CLEAN", "reasons": []},
                 "root/~mods/b/same_P.pak": {"verdict": "REVIEW", "reasons": [("Possible Hitbox Change", "moved")]},
                 "root/~mods/replay_P.pak": {"verdict": "TRUSTED", "reasons": [], "note": "approved"},
                 "root/~mods/locked_P.pak": {"verdict": "ERROR", "note": "in use"}}
        return [p.replace("/", os.sep) for p in files], {p.replace("/", os.sep): r for p, r in files.items()}

    def test_items_land_in_the_right_bucket(self):
        paths, results = self.results()
        summary, items = scanner.mod_scan_items(paths, results, "root")
        where = {i["title"].split("  -  ")[0]: i["bucket"] for i in items}
        self.assertEqual(where["cheat_P.pak"], "high")
        self.assertEqual(where[os.path.join("~mods", "b", "same_P.pak")], "high")    # same name twice: folder shown
        self.assertEqual(where["locked_P.pak"], "high")
        self.assertEqual(where["skin_P.pak"], "low")
        self.assertEqual(where["replay_P.pak"], "safe")
        self.assertEqual(where[os.path.join("~mods", "a", "same_P.pak")], "safe")
        self.assertEqual(summary, "Checked 7 mod file(s): 3 high priority, 1 low priority, 3 safe")
        self.assertIn("4 -> 17", scanner.tree_as_text(summary, items))

    def test_three_buckets_fold_like_a_file_tree(self):
        paths, results = self.results()
        fake = FakeText()
        gui = gui_with(fake)
        gui.log_results(*scanner.mod_scan_items(paths, results, "root"))
        shown = fake.visible()
        self.assertIn("▾ ✖ High priority (3)", shown)
        self.assertIn("body 154% bigger", shown)                       # problems are open
        self.assertIn("▸ ⚠ Low priority (1)", shown)
        self.assertIn("▸ ✔ Safe (3)", shown)
        self.assertNotIn("skin_P.pak", shown)                          # closed buckets hide their files
        self.assertLess(shown.index("High priority"), shown.index("Low priority"))
        self.assertLess(shown.index("Low priority"), shown.index("Safe"))
        fake.click("▸ ⚠ Low priority")
        shown = fake.visible()
        self.assertIn("▾ ⚠ Low priority (1)", shown)
        self.assertIn("▸ skin_P.pak  -  Hitbox Shape Changed", shown)
        self.assertNotIn("4 -> 17", shown)                             # the file itself is still closed
        fake.click("▸ skin_P.pak")
        self.assertIn("4 -> 17", fake.visible())
        fake.click("▾ ⚠ Low priority")                       # closing the bucket hides the open file too
        self.assertNotIn("4 -> 17", fake.visible())
        fake.click("▸ ⚠ Low priority")
        self.assertIn("4 -> 17", fake.visible())                       # and it comes back as it was
        self.assertIn("plain_P.pak", fake.everything())                # saved reports keep everything

    def test_warnings_during_the_match_join_the_low_bucket(self):
        paths, results = self.results()
        fake = FakeText()
        gui = gui_with(fake)
        gui._warned, gui.rt = set(), scanner.RuntimeState()
        gui.log_results(*scanner.mod_scan_items(paths, results, "root"))
        fake.insert("end", "Live Guard is on.\n\n", ("CLEAN",))            # ordinary log lines after the results
        gui._raise_warning("GAME LAUNCH OPTIONS", "starts with -someoption")
        gui._raise_warning("PROXY DLL", "first_lib.dll loaded from the game folder")
        gui._raise_warning("PROXY DLL", "second_lib.dll loaded from the game folder")      # same kind: merged
        shown = fake.visible()
        self.assertIn("Low priority (3)", shown)
        fake.click("▸ ⚠ Low priority")
        fake.click("▸ Warning: Proxy dll")
        shown = fake.visible()
        self.assertIn("first_lib.dll", shown)
        self.assertIn("second_lib.dll", shown)
        self.assertEqual(shown.count("Warning: Proxy dll"), 1)
        # the warnings sit inside the bucket, above the later log line
        self.assertLess(shown.index("second_lib.dll"), shown.index("Safe ("))
        self.assertLess(shown.index("Safe ("), shown.index("Live Guard is on."))
        self.assertIn("High priority (3)", fake.visible())

    def test_log_cannot_be_edited_but_can_be_copied(self):
        gui = object.__new__(scanner.ModernAntiCheat)
        key = lambda sym, state=0: gui._console_key(types.SimpleNamespace(keysym=sym, state=state))
        self.assertEqual(key("a"), "break")
        self.assertEqual(key("BackSpace"), "break")
        self.assertEqual(key("Delete"), "break")
        self.assertEqual(key("Return"), "break")
        self.assertIsNone(key("c", 0x4))                                   # Ctrl+C
        self.assertIsNone(key("a", 0x4))                                   # Ctrl+A
        self.assertIsNone(key("Down"))
        self.assertEqual(key("v", 0x4), "break")                           # Ctrl+V

    def test_without_a_window_results_are_plain_text(self):
        paths, results = self.results()
        lines = []
        gui = object.__new__(scanner.ModernAntiCheat)
        gui.log = lambda message: lines.append(message)
        gui.log_results(*scanner.mod_scan_items(paths, results, "root"))
        self.assertIn("High priority (3)", lines[0])


if __name__ == "__main__":
    unittest.main()
