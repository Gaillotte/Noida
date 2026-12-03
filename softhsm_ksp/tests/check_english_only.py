#!/usr/bin/env python3
"""Fail if a source comment or a test name is still in French.

    python3 tests/check_english_only.py

Exit 0 clean, 1 if anything is flagged.

WHY THIS EXISTS. CLAUDE.md's Code Conventions say "all comments and
identifiers in English", and its session log records session 1 as having
translated "all 44 source / header / test .c / .h files from French to
English". That claim was not true: four files still carried French comments
years of sessions later, and one of them was inside an ASSERTION NAME —
`ASSERT_OK("DeleteKey sans handles -> OK", ...)` — which prints in the test
output every run, where nobody noticed it.

They were found by accident, by an external security scanner: a CWE-327
weak-crypto rule matched the bare substring "des" in "pour construire des
signatures DER", the French article. A scanner looking for DES found French
instead.

That is the same shape as every other defect this repository keeps logging:
a documented claim nobody re-checked. So the convention stops being prose
and becomes a check, which is what the five existing `check_*.py` scripts
did for the matrix, the property tables, the test counts, the mock and the
registration script.

HOW IT DECIDES. Matching "French" by dictionary is hopeless in a codebase
full of identifiers; the word list below is deliberately narrow — short,
very common French function words that are NOT English words and not
plausible identifiers, plus a few that appeared in the real leftovers. The
guard against false positives is the second half of each check:

  - `des` is also the uppercase algorithm name DES, used on purpose in
    negative tests (`KSP_CreatePersistedKey(..., L"DES", ...)` proves an
    unsupported algorithm is refused). So the match is case-SENSITIVE for
    that word, and `DES` passes while `des` does not.
  - A word is only flagged inside a comment or a string literal, never in
    code, so an identifier that happens to contain one is not a finding.

Adding a word here is cheap; removing a false positive after the fact is
not, so prefer a narrow list and extend it when a real leftover escapes.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(ROOT)

# Relative to the REPOSITORY root, not to softhsm_ksp/. scripts/ sits
# beside it and holds a real build script, so scanning only softhsm_ksp
# would put .sh in the extension list while covering no .sh file at all —
# coverage that looks real and is not, which is the failure mode this whole
# family of checks exists to prevent. Verified by injection: French in
# scripts/build_softhsm_linux.sh is now reported, and was not before.
SCAN_DIRS = ('softhsm_ksp/src', 'softhsm_ksp/tests', 'softhsm_ksp/tools',
             'scripts')

# .c and .h were the whole list when this was written, and that was too
# narrow: the very next scan found French in tools/register_ksp.reg, a file
# this check could not see. The convention is "all comments and identifiers
# in English", not "all C comments", so every text file a human writes in
# this tree is in scope. Shell, PowerShell, makefiles and .reg all carry
# comments; .md is deliberately excluded because the documentation quotes
# French nowhere and prose would produce false positives on names.
SCAN_EXT = ('.c', '.h', '.ps1', '.reg', '.sh', '.py')
SCAN_NAMES = ('Makefile', 'Makefile.linux')

# This file is excluded from its own scan, and it is the only exclusion.
# Its rule table IS a list of French words in string literals, and its
# docstring explains each one, so scanning itself reports 34 findings that
# are the check working rather than a convention being broken. A linter
# does not lint its own rule table.
#
# Scoped to this one path rather than to a pattern: any OTHER Python file
# in the tree that acquires a French comment should still fail, which is
# why .py stayed in SCAN_EXT instead of being dropped to dodge this.
SKIP_FILES = ('softhsm_ksp/tests/check_english_only.py',)

# Case-insensitive: these are not English words and not plausible
# identifiers in this codebase.
FRENCH_CI = (
    'pour', 'avec', 'dans', 'cette', 'une', 'aucun', 'selon', 'sans',
    'alors', 'toujours', 'jamais', 'obligatoire', 'obligatoires',
    'construire', 'retourne', 'vérifier', 'vérifie', 'déjà', 'être',
    'doit', 'lorsque', 'ainsi', 'entre', 'chaque', 'plusieurs',
    'inclure', 'minimal pour',
)

# Case-SENSITIVE: lowercase only, because the uppercase form is a real
# algorithm name this project deliberately tests the refusal of.
FRENCH_CS = ('des', 'les', 'est', 'sur')

COMMENT_OR_STRING = re.compile(
    r'/\*.*?\*/'           # C block comment
    r'|//[^\n]*'           # C line comment
    r'|<#.*?#>'             # PowerShell block comment
    r'|[#;][^\n]*'          # #: shell/python/make/PowerShell; ;: .reg
    r'|"(?:[^"\\]|\\.)*"'  # string literal
    r"|L\"(?:[^\"\\]|\\.)*\""
    r"|'(?:[^'\\]|\\.)*'",
    re.S)


def spans(text):
    """The (start, end, body) of every comment and string literal."""
    return [(m.start(), m.end(), m.group(0))
            for m in COMMENT_OR_STRING.finditer(text)]


def line_of(text, pos):
    return text.count('\n', 0, pos) + 1


def check_file(path):
    with open(path, encoding='utf-8') as f:
        text = f.read()
    out = []
    for start, _end, body in spans(text):
        for word in FRENCH_CI:
            for m in re.finditer(r'(?<![A-Za-z])' + re.escape(word)
                                 + r'(?![A-Za-z])', body, re.I):
                out.append((line_of(text, start + m.start()), word,
                            body[max(0, m.start() - 30):m.start() + 40]))
        for word in FRENCH_CS:
            for m in re.finditer(r'(?<![A-Za-z])' + re.escape(word)
                                 + r'(?![A-Za-z])', body):
                out.append((line_of(text, start + m.start()), word,
                            body[max(0, m.start() - 30):m.start() + 40]))
    return out


def main():
    files = []
    for d in SCAN_DIRS:
        base = os.path.join(REPO, d)
        for dirpath, dirnames, names in os.walk(base):
            dirnames[:] = [n for n in dirnames if not n.startswith('.')]
            for n in sorted(names):
                if not (n.endswith(SCAN_EXT) or n in SCAN_NAMES):
                    continue
                full = os.path.join(dirpath, n)
                if os.path.relpath(full, REPO) in SKIP_FILES:
                    continue
                files.append(full)

    findings = []
    for path in sorted(files):
        for line, word, ctx in check_file(path):
            findings.append((os.path.relpath(path, REPO), line, word,
                             ' '.join(ctx.split())))

    if not findings:
        print('check_english_only: %d text files, all comments and test '
              'names in English.' % len(files))
        return 0

    print('check_english_only: %d French word(s) left in comments or test '
          'names.\n' % len(findings))
    for rel, line, word, ctx in findings:
        print('  %s:%d  %r' % (rel, line, word))
        print('      ...%s...' % ctx)
    print('\nCLAUDE.md Code Conventions: "all comments and identifiers in '
          'English".\nTranslate the line, or — if a word is a genuine '
          'identifier or an algorithm\nname — narrow the list in this '
          'script and say why.')
    return 1


if __name__ == '__main__':
    sys.exit(main())
