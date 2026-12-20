# A match isn't a verdict: two synthetic triage cases

Run from the repository root with Python and the project's installed requirements:

    python examples/triage_demo.py

The script creates a fictional CSV export and an inert DEX-like byte string in a temporary directory. It calls the local triage CLI, never contacts any indicator or loads an APK on a device, and prints only reduced results. Raw reports are removed with the temporary directory.

| Case | Input | Output to look for | Analyst decision |
| --- | --- | --- | --- |
| Published fingerprint | A fictional record with the SHA-256 of one Android indicator already attributed in the catalog; a second synthetic row is a non-match | `1 of 2 rows matched; type=sha256` | Check what produced the record and whether it refers to an actual collected file before drawing conclusions. |
| String heuristic | An inert test file with the marker combination used by the TZRat YARA test | `Android_TZRat_DEX_markers` | Treat it as a lead. The same markers matched a file this demo just created: they cannot prove infection by themselves. |

Both cases return the CLI's exit code for a match, not a blocking decision. See [Validation](../README.md#validation) for the existing synthetic regression tests and the benign-corpus gap. This demonstration measures neither coverage on devices nor the false-positive rate.
