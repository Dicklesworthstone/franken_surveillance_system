"""Exercise publication across good, interrupted, and retried native runs."""

import json
from hashlib import sha256
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest

publish_take = run_path(str(Path(__file__).with_name("watch-evidence.py")))["publish_take"]


class NativePublication(unittest.TestCase):
    def test_previous_generation_stays_readable_until_replacement_is_complete(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            take = root / "intrusion"
            stage = root / "first"
            take.mkdir()
            stage.mkdir()
            original = b"first retained receipt"
            name = sha256(original).hexdigest() + ".txt"
            (stage / name).write_bytes(original)
            old_boxes = b'{"cameras":{"entry":[]}}'
            publish_take(take, stage, {"take": "first"}, old_boxes)
            published = (take / "native.json").read_bytes()
            prior = json.loads(published)
            self.assertEqual((take / prior["detector_boxes"]).read_bytes(), old_boxes)

            stage = root / "second"
            stage.mkdir()
            replacement = b"second retained receipt"
            receipt = sha256(replacement).hexdigest() + ".txt"
            (stage / receipt).write_bytes(b"partial copy")
            new_boxes = b'{"cameras":{"porch":[]}}'
            with self.assertRaisesRegex(ValueError, "Object bytes"):
                publish_take(take, stage, {"take": "second"}, new_boxes)
            self.assertEqual((take / "native.json").read_bytes(), published)
            self.assertEqual((take / "native-boxes.json").read_bytes(), old_boxes)
            self.assertEqual((take / "native/objects" / name).read_bytes(), original)

            (stage / receipt).write_bytes(replacement)
            publish_take(take, stage, {"take": "second"}, new_boxes)
            current = json.loads((take / "native.json").read_bytes())
            self.assertEqual((take / current["detector_boxes"]).read_bytes(), new_boxes)
            self.assertEqual((take / prior["detector_boxes"]).read_bytes(), old_boxes)
            self.assertCountEqual(current["retained_objects"], [
                "native/objects/" + receipt, current["detector_boxes"],
            ])


if __name__ == "__main__":
    unittest.main()
