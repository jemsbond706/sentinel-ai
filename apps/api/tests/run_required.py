"""Run named mandatory unittest suites; skipped or absent tests are failures."""

import argparse
import sys
import unittest


def run_required(named_suites, stream=None) -> int:
    out = sys.stderr if stream is None else stream
    suite = unittest.TestSuite()
    expected = 0
    for name, group in named_suites:
        count = group.countTestCases()
        if not count:
            print(f"Required suite has no tests: {name}", file=out)
            return 1
        expected += count
        suite.addTest(group)
    if not expected:
        print("No required suites selected", file=out)
        return 1

    result = unittest.TextTestRunner(stream=out, verbosity=2).run(suite)
    skipped = len(result.skipped)
    expected_failures = len(result.expectedFailures)
    print(
        f"Required tests: planned={expected} run={result.testsRun} "
        f"skipped={skipped} expected_failures={expected_failures}",
        file=out,
    )
    complete = result.testsRun == expected
    ok = result.wasSuccessful() and complete and not skipped
    return 0 if ok and not expected_failures else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("names", nargs="+", help="unittest module or test name")
    args = parser.parse_args()
    loader = unittest.TestLoader()
    groups = [(name, loader.loadTestsFromName(name)) for name in args.names]
    return run_required(groups)


if __name__ == "__main__":
    sys.exit(main())
