"""Synthetic checks for the mandatory CI runner, with no external system."""

import io
import unittest

from tests.run_required import run_required


class RequiredRunner(unittest.TestCase):
    def run_group(self, case):
        stream = io.StringIO()
        suite = unittest.TestLoader().loadTestsFromTestCase(case)
        code = run_required([("fixture", suite)], stream)
        return code, stream.getvalue()

    def test_passing_group_is_success(self):
        class Fixture(unittest.TestCase):
            def test_ok(self):
                self.assertTrue(True)

        code, output = self.run_group(Fixture)
        self.assertEqual(code, 0)
        self.assertIn("planned=1 run=1 skipped=0 expected_failures=0", output)

    def test_skipped_test_fails_even_if_unittest_says_ok(self):
        class Fixture(unittest.TestCase):
            @unittest.skip("fixture prerequisite absent")
            def test_skip(self):
                pass

        code, output = self.run_group(Fixture)
        self.assertEqual(code, 1)
        self.assertIn("planned=1 run=1 skipped=1", output)

    def test_class_setup_skip_fails_even_if_no_tests_run(self):
        class Fixture(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                raise unittest.SkipTest("fixture setup absent")

            def test_one(self):
                pass

            def test_two(self):
                pass

        code, output = self.run_group(Fixture)
        self.assertEqual(code, 1)
        self.assertIn("planned=2 run=0 skipped=1", output)

    def test_expected_failure_is_not_a_pass(self):
        class Fixture(unittest.TestCase):
            @unittest.expectedFailure
            def test_fail(self):
                self.fail("fixture")

        code, output = self.run_group(Fixture)
        self.assertEqual(code, 1)
        self.assertIn("expected_failures=1", output)

    def test_unexpected_success_is_not_a_pass(self):
        class Fixture(unittest.TestCase):
            @unittest.expectedFailure
            def test_now_passes(self):
                pass

        code, output = self.run_group(Fixture)
        self.assertEqual(code, 1)
        self.assertIn("UNEXPECTED SUCCESS", output)

    def test_subtest_skip_is_not_a_pass(self):
        class Fixture(unittest.TestCase):
            def test_parts(self):
                with self.subTest(part=1):
                    self.skipTest("fixture subtest")
                with self.subTest(part=2):
                    self.assertTrue(True)

        code, output = self.run_group(Fixture)
        self.assertEqual(code, 1)
        self.assertIn("planned=1 run=1 skipped=1", output)

    def test_failure_and_error_are_not_a_pass(self):
        class Fixture(unittest.TestCase):
            def test_failure(self):
                self.fail("fixture")

            def test_error(self):
                raise ValueError("fixture")

        code, output = self.run_group(Fixture)
        self.assertEqual(code, 1)
        self.assertIn("planned=2 run=2 skipped=0", output)

    def test_no_group_and_empty_named_group_are_not_a_pass(self):
        stream = io.StringIO()
        self.assertEqual(run_required([], stream), 1)
        self.assertIn("No required suites selected", stream.getvalue())
        stream = io.StringIO()
        self.assertEqual(
            run_required([("empty", unittest.TestSuite())], stream),
            1,
        )
        self.assertIn("Required suite has no tests: empty", stream.getvalue())


if __name__ == "__main__":
    unittest.main()
