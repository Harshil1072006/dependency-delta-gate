# Dependency Delta Gate

AI-assisted portfolio demo based on fictional inputs. It runs offline and does not contact, scan, or test systems.

Compares prior and current risk exports by exact package and advisory identity. New or raised high/critical findings block unless an owned exception remains valid. Expired high/critical exceptions also block; expiry is inclusive. No advisory lookup, version parsing, or dependency execution. The demo blocks on a raised advisory whose exception expired.

## Demo output

![Terminal output from the extended dependency-delta-gate example](docs/terminal-preview.png)

Captured from the extended synthetic fixture. The [full JSON output](verification/extended.output.json) is clickable and copyable.

## Run and verify

Requires Python 3.10 or newer. No third-party dependencies.

```sh
python3 main.py examples/demo.json
python3 -m unittest discover -v
```

Results are JSON. Malformed input exits 2; reported findings are data, not a nonzero process status. See the fixture for the input schema. Dates use ISO calendar format.

## Extended scenario

See [implementation notes](DESIGN.md) and run `python3 main.py examples/extended.json`.

## Reproduce the results

Run `python3 main.py examples/extended.json` to replay the extended case. Compare the output with [the captured result](verification/extended.output.json). Run `python3 verification/replay.py` to verify both fixtures against the captured output. The [verification record](verification/result.json) records fixture and output hashes.
