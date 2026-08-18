"""Checks and summaries the CI workflows run.

Each subcommand reads what a tool wrote and turns it into a pass or a fail,
or into a Markdown table for the job summary:

- ``wait URL``: waits until a server answers at ``URL``.
- ``h2spec REPORT [--allow PACKAGE::CASE ...]``: fails on any h2spec failure
  or error in a JUnit report that is not allowed by name.
- ``autobahn INDEX AGENT``: fails unless every Autobahn case for ``AGENT`` ended
  OK or INFORMATIONAL, both in behaviour and in how it closed.
- ``bench JSONL TITLE``: writes the benchmark harness's JSON lines as a
  Markdown table.
- ``load JSONL TITLE``: writes load runs (see ``Load.record``) as a Markdown
  table.

Kept to the standard library and to Python 3.8, since it runs on whatever
interpreter a CI runner has.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree
from typing import Dict, List, Optional, Sequence, Tuple


class Wait:
    """Waiting for a server to come up."""

    #: Seconds between attempts.
    INTERVAL: float = 0.2

    @classmethod
    def until(cls, url: str, timeout: float) -> bool:
        """Whether ``url`` answered within ``timeout`` seconds.

        Any HTTP answer counts, an error status included: the question is
        whether something is listening, not what it says.
        """
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=cls.INTERVAL * 5):
                    return True
            except urllib.error.HTTPError:
                return True
            except (urllib.error.URLError, OSError):
                time.sleep(cls.INTERVAL)

        return False


class H2spec:
    """Reading an h2spec JUnit report."""

    @staticmethod
    def problems(path: str) -> List[Tuple[str, str, str]]:
        """Every case that failed or errored, as (package, case, message)."""
        root = xml.etree.ElementTree.parse(path).getroot()
        found: List[Tuple[str, str, str]] = []

        for case in root.iter("testcase"):
            for kind in ("failure", "error"):
                for problem in case.findall(kind):
                    message = (problem.text or "").strip().replace("\n", " / ")
                    found.append((case.get("package", ""), case.get("classname", ""), message))

        return found

    @classmethod
    def check(cls, path: str, allowed: Sequence[str]) -> int:
        """Prints the outcome and returns the exit status."""
        root = xml.etree.ElementTree.parse(path).getroot()
        total = sum(1 for _ in root.iter("testcase"))
        problems = cls.problems(path)
        unexpected = [problem for problem in problems if "{}::{}".format(problem[0], problem[1]) not in allowed]

        print("h2spec: {} cases, {} failed ({} allowed)".format(total, len(problems), len(problems) - len(unexpected)))
        for package, case, message in problems:
            mark = "allowed" if (package, case, message) not in unexpected else "FAILED"
            print("  [{}] {} {}: {}".format(mark, package, case, message))

        return 1 if unexpected or total == 0 else 0


class Autobahn:
    """Reading an Autobahn fuzzingclient report."""

    #: Outcomes that are a pass.
    PASSING: Tuple[str, ...] = ("OK", "INFORMATIONAL")

    @staticmethod
    def order(case: str) -> List[int]:
        """A case id such as ``9.3.1`` as numbers, so cases sort as they read."""
        return [int(part) for part in case.split(".")]

    @classmethod
    def check(cls, path: str, agent: str) -> int:
        """Prints the outcome and returns the exit status."""
        with open(path, encoding="utf-8") as file:
            cases: Dict[str, Dict[str, object]] = json.load(file)[agent]

        failed: List[str] = []
        counts: Dict[str, int] = {}

        for case in sorted(cases, key=cls.order):
            result = cases[case]
            behavior = str(result.get("behavior"))
            closing = str(result.get("behaviorClose"))
            counts[behavior] = counts.get(behavior, 0) + 1

            if behavior not in cls.PASSING or closing not in cls.PASSING:
                failed.append("{} {} {}".format(case, behavior, closing))

        print("autobahn: {} cases {}".format(len(cases), counts))
        for line in failed:
            print("  FAILED " + line)

        return 1 if failed or not cases else 0


class Summary:
    """Writing Markdown for a job summary."""

    @staticmethod
    def escape(text: object) -> str:
        """A table cell that cannot break the table."""
        return str(text).replace("|", "\\|").replace("\n", " ")

    @classmethod
    def table(cls, headings: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
        """A Markdown table."""
        lines = ["| " + " | ".join(cls.escape(heading) for heading in headings) + " |"]
        lines.append("|" + "|".join("---" for _ in headings) + "|")
        lines.extend("| " + " | ".join(cls.escape(cell) for cell in row) + " |" for row in rows)
        return "\n".join(lines)

    #: Time units, largest first, as (seconds in one, symbol).
    TIME_UNITS: Tuple[Tuple[float, str], ...] = ((1.0, "s"), (1e-3, "ms"), (1e-6, "µs"), (1e-9, "ns"))

    @classmethod
    def quantity(cls, value: object, unit: str) -> str:
        """A measured value as a person reads it: a time in its own unit."""
        if not isinstance(value, (int, float)):
            return "{} {}".format(value, unit)

        if unit == "seconds":
            for scale, symbol in cls.TIME_UNITS:
                if abs(value) >= scale or scale == cls.TIME_UNITS[-1][0]:
                    return "{:.3g} {}".format(value / scale, symbol)

        return "{:.4g} {}".format(value, unit)

    @staticmethod
    def records(path: str) -> List[Dict[str, object]]:
        """The JSON objects of a JSON-lines file, skipping anything else."""
        records: List[Dict[str, object]] = []

        with open(path, encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    records.append(json.loads(line))
                except ValueError:
                    continue

        return records

    @classmethod
    def bench(cls, path: str, title: str) -> str:
        """The benchmark harness's results, one table per group."""
        groups: Dict[str, List[Sequence[object]]] = {}

        for record in cls.records(path):
            columns = record.get("columns")
            detail = ", ".join("{} {}".format(key, value) for key, value in columns.items()) if isinstance(columns, dict) else ""
            row = [record.get("case"), cls.quantity(record.get("value"), str(record.get("unit"))), detail]
            groups.setdefault(str(record.get("group")), []).append(row)

        parts = ["## " + title, ""]
        for group, rows in groups.items():
            parts.extend(["<details><summary>{} ({} cases)</summary>".format(cls.escape(group), len(rows)), ""])
            parts.extend([cls.table(["case", "result", "detail"], rows), "", "</details>", ""])

        return "\n".join(parts)

    @classmethod
    def load(cls, path: str, title: str) -> str:
        """Load runs, one row each."""
        rows = [[record.get("server"), record.get("case"), record.get("requests_per_second"), record.get("detail")] for record in cls.records(path)]
        return "\n".join(["## " + title, "", cls.table(["server", "case", "req/s", "detail"], rows), ""])


class Command:
    """The command line."""

    @staticmethod
    def parser() -> argparse.ArgumentParser:
        """The argument parser for every subcommand."""
        parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
        commands = parser.add_subparsers(dest="command", required=True)

        wait = commands.add_parser("wait")
        wait.add_argument("url")
        wait.add_argument("--timeout", type=float, default=60.0)

        h2spec = commands.add_parser("h2spec")
        h2spec.add_argument("report")
        h2spec.add_argument("--allow", action="append", default=[], help="PACKAGE::CASE of an accepted failure")

        autobahn = commands.add_parser("autobahn")
        autobahn.add_argument("index")
        autobahn.add_argument("agent")

        for name in ("bench", "load"):
            summary = commands.add_parser(name)
            summary.add_argument("jsonl")
            summary.add_argument("title")

        return parser

    @classmethod
    def run(cls, arguments: Optional[Sequence[str]] = None) -> int:
        """Runs one subcommand and returns its exit status."""
        options = cls.parser().parse_args(arguments)

        if options.command == "wait":
            if Wait.until(options.url, options.timeout):
                return 0
            print("nothing answered at {} within {} s".format(options.url, options.timeout), file=sys.stderr)
            return 1

        if options.command == "h2spec":
            return H2spec.check(options.report, options.allow)

        if options.command == "autobahn":
            return Autobahn.check(options.index, options.agent)

        if options.command == "bench":
            print(Summary.bench(options.jsonl, options.title))
            return 0

        print(Summary.load(options.jsonl, options.title))
        return 0


if __name__ == "__main__":
    sys.exit(Command.run())
