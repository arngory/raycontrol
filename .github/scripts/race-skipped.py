"""The tests the race detector skips, for CI to run them without it (ci.yml, test).

CI runs go test -race, and a measurement does not run under the race detector (it makes every goroutine and
allocation larger, and sync.Pool drops what is put back): each package that has them has a constant true in a test
file of //go:build race (raceDetector, raceOn), and a test skips, or a helper drops its bound, on it. Without a run of
their own the bounds they pin (dohconn's ConnHold and the rest, render's heap, naive's tunnel cost and allocation
bounds) would never be checked. The list is read from the source, so a new such test is in it as it comes: a Test or
Fuzz function that names a package's race constant, or a helper of its test files that names one (transitively),
and every Test or Fuzz function of a test file of //go:build !race.

Usage: race-skipped.py [ROOT] prints the -run pattern on its first line and the packages on its second; exit status
1 when it finds none (a constant renamed, the convention gone: an empty pattern would run every test).
"""

import pathlib
import re
import sys

BUILD = re.compile(r"^//go:build (.+)$", re.M)
CONST = re.compile(r"^const (\w+) = true$", re.M)
FUNC = re.compile(r"^func (?:\([^)]*\) )?(\w+)", re.M)
TEST = re.compile(r"(?:Test|Fuzz)(?![a-z])\w*")
COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def funcs(text):
    """The top-level functions of a file, by name, each with its body to the next declaration (comments out)."""
    text = COMMENT.sub("", text)
    out = {}
    starts = list(FUNC.finditer(text))
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        body = text[m.end():end]
        decl = re.search(r"^(?:type|var|const|import)\b", body, re.M)
        out[m.group(1)] = body[: decl.start()] if decl else body
    return out


def skipped(pkg):
    """The tests of the package in directory pkg that the race detector skips."""
    files = {f: f.read_text() for f in sorted(pkg.glob("*_test.go"))}
    consts, bodies, tests = set(), {}, set()
    for f, text in files.items():
        build = BUILD.search(text)
        constraint = build.group(1).strip() if build else ""
        if constraint == "race":
            consts.update(CONST.findall(text))
        for name, body in funcs(text).items():
            bodies[name] = body
            if "!race" in constraint and TEST.fullmatch(name):
                tests.add(name)
    if not consts:
        return tests
    names = set(consts)
    while True:  # helpers that name a constant, or a helper that does
        more = {n for n, b in bodies.items() if n not in names and not TEST.fullmatch(n)
                and any(re.search(rf"\b{re.escape(x)}\b", b) for x in names)}
        if not more:
            break
        names |= more
    for n, b in bodies.items():
        if TEST.fullmatch(n) and any(re.search(rf"\b{re.escape(x)}\b", b) for x in names):
            tests.add(n)
    return tests


def main():
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    found = {}
    for pkg in sorted({f.parent for f in root.rglob("*_test.go")}):
        rel = pkg.relative_to(root)
        if any(p in ("vendor", "testdata") or p.startswith((".", "_")) for p in rel.parts):
            continue
        tests = skipped(pkg)
        if tests:
            found["./" + rel.as_posix()] = tests
    if not found:
        sys.exit("race-skipped.py: no test skips under the race detector: has the convention changed?")
    names = sorted(set().union(*found.values()))
    print("^(" + "|".join(names) + ")$")
    print(" ".join(found))


if __name__ == "__main__":
    main()
