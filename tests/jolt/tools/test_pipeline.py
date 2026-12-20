import unittest

from analyze_pipeline import validate
from pipeline import cases


class TestRejection(unittest.TestCase):
    def setUp(self):
        self.meta = dict(sweep=False, rounds=5, warmup=120, sample=600,
                         cases=[list(c) for c in cases()])

    def load(self, name):
        step = dict(alive=2049, active=2048, substeps=1, pending_tasks=0, motions_skipped=0,
                    contacts_skipped=0, extract_threads=1, contact_threads=1, total_us=10,
                    motions_committed=2049, contacts_processed=100, contacts=100,
                    buffer_peak=100, motion_hash="a", contact_hash="b")
        return dict(scenario="heavy", dynamic_count_arg=0, thread_budget=1, mode="hash",
                    subscription=100, parallel_extract=False, seed=1234, round=int(name[0]),
                    warmup=120, sample=600, checks=dict(all_steps_ok=True, caller_thread_only=True,
                    pending_tasks_zero=True, capacity_ok=True),
                    steps=[dict(step, step=120+i) for i in range(600)])

    def test_bad_samples(self):
        for field, bad in (("motion_hash", "bad"), ("contact_hash", "bad"), ("pending_tasks", 1),
                           ("contacts_processed", 0), ("motions_committed", 1), ("total_us", float("nan"))):
            def corrupt(name):
                data = self.load(name)
                if name.startswith("1-"):
                    data["steps"][17][field] = bad
                return data

            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "1-000"):
                validate(self.meta, corrupt)


if __name__ == "__main__":
    unittest.main()
