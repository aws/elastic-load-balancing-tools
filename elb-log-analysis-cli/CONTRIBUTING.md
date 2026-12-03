# Contributing

This guide explains how to extend ELB Log Analysis: how to add a new report module,
register it, document it, and validate it, plus the conventions every contribution is
expected to follow. It also covers how to add a whole new load balancer log type. The
tool is intentionally lightweight (plain `input()` prompts for the interactive menu and
the standard library's `argparse` for scripted use, with no third-party CLI library), so
the conventions below keep modules consistent and safe to run against very large log sets.

## Conventions

### Naming

- **Files:** `snake_case.py` (all lowercase with underscores).
- **Functions:** `snake_case`; private helpers are prefixed with `_`.
- **Constants:** `UPPER_SNAKE_CASE`.

### Directory layout

Report modules live under `modules/<lb_log_type>/`, one subdirectory per load balancer
log type:

| Log type | Directory |
|----------|-----------|
| CLB access logs | `modules/clb_access_logs/` |
| ALB access logs | `modules/alb_access_logs/` |
| ALB connection logs | `modules/alb_connection_logs/` |
| ALB health check logs | `modules/alb_health_check_logs/` |
| NLB access logs | `modules/nlb_access_logs/` |

Each module filename is prefixed with the log type abbreviation so modules can be
imported directly without aliases:

| Log type | File prefix | Example |
|----------|-------------|---------|
| ALB access logs | `alb_` | `alb_top_talkers.py` |
| ALB connection logs | `alb_conn_` | `alb_conn_time_range.py` |
| ALB health check logs | `alb_hc_` | `alb_hc_latency.py` |
| CLB access logs | `clb_` | `clb_response_codes.py` |
| NLB access logs | `nlb_` | `nlb_top_talkers.py` |

Each log type directory keeps a `parser.py` (an internal utility, not registered in the
CLI). Cross-cutting parsing helpers live in `modules/parser_common.py` and are
re-exported by each log type's `parser.py`.

### Imports

- Order imports as standard library first, then third-party (`boto3`, `pandas`,
  `tabulate`), then local modules.
- Import report modules directly by their prefixed name, without aliases, e.g.
  `from modules.alb_access_logs import alb_top_talkers`, and call `mod.run(log_dir, ...)`.

## Adding a New Report Module

### 1. Create the module file

Add a Python file in the appropriate `modules/<lb_log_type>/` directory using the prefix
from the table above (for example `modules/alb_access_logs/alb_your_report.py`).

### 2. Implement the module

Every module must expose:

- `TITLE` - a short string used as the report name in the CLI menu and printed as the
  report header.
- `DESCRIPTION` - a multi-line string explaining what the report does, printed below the
  title when the report runs.
- `run(log_dir, run_context)` - the entry point that reads logs from the given directory
  and prints results.

#### The `run_context` argument

`run_context` is a `RunContext` dataclass (defined at the top of `elb_log_analysis.py`)
that carries the caller's intent:

```python
@dataclass
class RunContext:
    interactive: bool = True       # False for scripted / non-interactive (argparse) runs
    drill_down: str | None = None  # optional drill-down target
```

Rules for module authors:

- **Interactive-only pause.** The mandatory end-of-report pause must run **only when
  interactive**:
  ```python
  if run_context is None or run_context.interactive:
      input("\nPress Enter to go back to the report menu...")
  ```
  In non-interactive mode the pause is skipped so scripted callers never block. No
  `input()` may ever be reached when `run_context.interactive` is `False`.
- **Backward-compatible default.** Declare the parameter as
  `run(log_dir, run_context=None)` and treat `None` as interactive
  (`run_context is None or run_context.interactive`). This keeps existing unit tests -
  which call `run(log_dir)` - working, while the CLI always passes an explicit
  `RunContext`.
- **Drill-down modules.** If your report offers an interactive drill-down, keep analysis
  separate from the interactive menu. On the interactive path, prompt as usual. On the
  non-interactive path (`run_context.interactive is False`): if `run_context.drill_down`
  is set, run exactly that one drill-down. If it is `None`, the behaviour depends on the
  cardinality of the drill-down target. For **bounded / low-cardinality** targets (status
  codes, nodes, target groups) run **all** drill-downs the data supports (e.g. every
  status code present, every node, every target group). For **unbounded /
  high-cardinality** targets (notably client IP) the module MUST NOT fan out over every
  value: with no explicit drill-down the per-value breakdown is skipped entirely to keep a
  scripted run bounded, and the module requires an explicit `--drill-down <value>`,
  printing a short note telling the caller to name one. Drill-down targets must be derived
  from the data the module already computes - never hardcoded - and no `input()` may be
  reached on this path.
- **Generic fallback breakdown modules.** Response Code Analysis drills into *any* status
  code present in the logs. Where a dedicated per-code module exists (e.g.
  `alb_http_400_analysis`) it is used; otherwise a generic fallback module
  (`alb_generic_code_breakdown` / `clb_generic_code_breakdown`) produces the breakdown.
  These fallback modules are invoked by a drill-down module - not registered in the CLI
  report registry - and take an extra positional argument:
  `run(log_dir, code, run_context=None)`, where `code` is the status code to break down.
  Add per-code coverage by creating a dedicated module and registering it in the
  `analysis_modules` dict; codes without one automatically fall through to the generic
  breakdown.

#### Per-node breakdowns

For per-node (load balancer node IP) breakdowns, use `get_node_ip(line, filename)` from
`modules/parser_common.py` (re-exported by each log type's `parser.py`) rather than
parsing the filename directly. It prefers the in-line node IP field present in
CloudWatch-delivered logs and falls back to the node IP encoded in the S3 object
filename, so per-node reports work for both S3 and CloudWatch log sources.

#### Output formatting rules

- **Table format.** All tabular output must use `tabulate` with `tablefmt='github'` so it
  is markdown-compatible and easy to paste into wikis, support cases, or documents.
- **Header layout.** Every `run()` must print the report header: `TITLE` between `===`
  lines, then a blank line, then `DESCRIPTION`, then a blank line and a `─` separator
  before the first table.
- **Index.** Use `showindex=False` unless the index itself is meaningful (for example a
  time-based index in over-time reports).
- **Over-time gap filling.** Over-time reports must show every minute - build a complete
  time sequence with `pd.date_range` and reindex onto it so periods with no traffic are
  shown explicitly rather than silently omitted. Count tables fill empty minutes with `0`
  (`reindex(fill_value=0)`). Latency and other value tables show `-` instead, because a
  minute with no traffic has no latency, and `0` would read as zero milliseconds.
- **Percentile / stat ordering.** Order percentile and stat rows or columns from highest
  to lowest percentile first (P99, P95, P90, P80, P50), then MAX, AVG, MIN.
- **Wide tables.** When a pivot table exceeds 7 columns (for example per-node
  breakdowns), split it into multiple tables of up to 7 columns each; include the Total
  column in every chunk for context.
- **Limited-subset tables.** When a table shows a limited subset (for example top N), the
  title must state the limit and the total count, e.g.
  "Top 20 client talkers (10,000 total requests)".
- **Section separators.** Precede each separate table section with
  `print(f"\n{'─'*60}")`. Section titles following a separator include a leading `\n` for
  spacing: `print(f"\n  Section Title\n")`.
- **Input prompts.** Prefix every user input prompt with the 🔍 emoji, e.g.
  `input("\n🔍 prompt text: ")`.
- **Helper text (optional).** Interpretation guidance is optional. When included, use
  emoji headings for scanability: `⚠️  Possible causes:`, `💡 Recommendations:`,
  `📄 Documentation:`. Precede helper text with a separator and a blank `print()` line.
  Wrap each bullet at ~14 words per line for terminal readability, with continuation
  lines indented to align under the bullet text. Entries in the `📄 Documentation:`
  section use the format `• Title - URL` and must stay on a single line regardless of
  length. Any links should point to public AWS documentation.

### 3. Register the module

In `elb_log_analysis.py`, import your module and add it to the appropriate reports dict.
The registries are `CLB_ACCESS_LOGS`, `ALB_ACCESS_LOGS`, `ALB_CONNECTION_LOGS`,
`NLB_ACCESS_LOGS`, and `ALB_HEALTH_CHECK_LOGS`. Each entry maps the menu key (also used
by `--report`) to a `(name, module)` tuple. For example, for ALB access logs:

```python
from modules.alb_access_logs import alb_your_report

ALB_ACCESS_LOGS = {
    # ... existing entries ...
    'N': ('Your Report', alb_your_report),
}
```

### 4. Update the README

Add your report to the **Available Reporting Modules** table in `README.md` with the full
`TITLE` and `DESCRIPTION`.

### 5. Validate against test data

Run your module against generated test data and add automated tests. See
[Testing](#testing) below.

## Parsing and Scalability

Report modules must handle tens of gigabytes of logs without excessive memory use.
Follow these rules.

### Parsing per log type

- **ALB access logs:** fields 0-11 appear before any quoted field and can be extracted
  safely with `line.split(' ')`. For fields at position 12+ (e.g. `request_line`,
  `target_group_arn`, `request_creation_time`), use the shared parser at
  `modules/alb_access_logs/parser.py`, which handles quoted fields correctly via regex.
- **CLB access logs:** fields 0-10 appear before any quoted field and can be extracted
  with `line.split(' ')`. For the quoted `"request"` field (method and URL), use
  `re.search(r'"(\S+) (\S+) \S+"', line)`. For fields after position 10 by index, use the
  shared parser at `modules/clb_access_logs/parser.py`.
- **NLB access logs:** all fields are simple space-delimited tokens (no quoted fields with
  spaces currently), so use `line.split(' ')`. A shared parser at
  `modules/nlb_access_logs/parser.py` exists for future-proofing.
- Only import a parser when the module needs quoted fields; regex parsing is 3-5x slower
  than `split(' ')` per line.

### Forward compatibility

AWS appends new fields to the end of log entries over time (sometimes preceded by a
trailing `-` placeholder). All parsers and modules must:

1. Use minimum field-count checks (`len(fields) < N`), never exact equality.
2. Access fields by positional index from the start, never negative indexing on log line
   fields.
3. Silently ignore extra trailing fields.

### Memory and performance

- **Stream, don't accumulate:** read files line-by-line; never load a whole file into
  memory.
- **Bounded memory:** if you must collect data (for example into a DataFrame), ensure
  growth is bounded by the number of *unique keys* (IPs, status codes, etc.), not the
  total line count. Where full-line accumulation is unavoidable (for example percentile
  calculations), use chunked reads or streaming approximations for large datasets.
- **Prefer pandas** `groupby`, `value_counts`, and `pivot` over manual `Counter`/dict
  logic. Only skip pandas for pure accumulators (a running total or min/max with no
  grouping).
- **No unnecessary copies:** avoid re-parsing or duplicating data already extracted.

## Adding a New Load Balancer Log Type

1. Add the appropriate `modules/<lb_log_type>/` directory (with `__init__.py` and a
   `parser.py`).
2. Add log listing and download logic in `downloader.py`.
3. Add report modules following the conventions above.
4. Register the new type and its reports dict in `elb_log_analysis.py`.

## Testing

### Generating test data

Scripts in `test/` produce realistic log files matching the exact field order and format
documented by AWS. Each script takes an output directory as its first positional argument.

```bash
python3 test/generate_alb_access_logs.py <output_dir> --requests 1000 --files 3
python3 test/generate_alb_connection_logs.py <output_dir> --connections 500 --files 3
python3 test/generate_alb_health_check_logs.py <output_dir> --checks 500 --files 3
python3 test/generate_clb_access_logs.py <output_dir> --requests 1000 --files 3
python3 test/generate_nlb_access_logs.py <output_dir> --connections 500 --files 3
```

Common flags:

- `--files N` sets the number of output files.
- `--requests` / `--connections` / `--checks` set the total number of log entries.
- `--ipv6-ratio FLOAT` (0.0-1.0, default `0.0`) sets the fraction of clients (and
  targets/backends, where the format has them) written as IPv6. Load balancer node IPs
  in filenames remain IPv4. Validate IP/port parsing changes with `--ipv6-ratio` data as
  well as the IPv4 default.
- `generate_alb_connection_logs.py` also accepts `--no-mtls` to omit the mTLS cert fields.

ALB, NLB, and connection/health-check generators write gzip `.log.gz` files; the CLB
generator writes plain-text `.log` files.

Test data principles:

- Generated logs must match the exact field order and format from AWS documentation.
- Include realistic distributions: roughly 85% 200s, a mix of 4xx/5xx, and varied
  latencies.
- Filenames must follow the real S3 object naming convention for each LB type.
- Always validate a new or changed generator by running the existing report modules
  against its output.

### Running the automated tests

The project uses `pytest`. Tests live in `test/` alongside the data generators and are
self-contained (they build their own log directories via `tmp_path` and do not depend on
data in `/tmp`). Install the development dependencies (runtime dependencies plus pytest)
and run the suite from the `elb-log-analysis-cli` folder:

```bash
pip install -r requirements-dev.txt
python3 -m pytest test          # all tests
python3 -m pytest -v test        # verbose
python3 -m pytest test/test_alb_access_logs.py   # a single file
```

A shared `conftest.py` provides an autouse `mock_input` fixture that patches
`builtins.input`, so end-of-report pauses never block the tests, and an `empty_log_dir`
fixture. Each log type has its own test file that constructs valid log lines, runs every
module against varied data, and also runs each module against an empty directory to
confirm it does not crash. Tests verify that modules run and produce expected output, not
numeric correctness (numeric correctness is checked by manual validation).

### Coverage expectations

- Every report module in `modules/` must be runnable against corresponding test data.
- Every new log type generator must produce output parseable by its report modules.
- Cover edge cases: empty log files, logs with `-` fields (failed requests), and
  single-entry files.

### Optional: real logs from real load balancers

`test/cloudformation-build-test-infrastructure.yaml` can deploy real load balancers with
logging enabled so you can capture genuine AWS-written logs. It is for testing only: it
creates billable resources, including internet-facing load balancers that accept HTTP
and HTTPS from anywhere (they serve a static demo page). Deploy it in a non-production
account and delete the stack as soon as you have collected the log intervals you need.

Deploy (replace the region and stack name as needed; allow 5-10 minutes after the stack
completes for the first 5-minute log files to appear):

```bash
aws cloudformation deploy \
  --template-file test/cloudformation-build-test-infrastructure.yaml \
  --stack-name elb-log-analysis-cli-test --region eu-west-1 --capabilities CAPABILITY_IAM
```

Optional parameters (pass with `--parameter-overrides Name=value`):

| Parameter | Default | Purpose |
|-----------|---------|---------|
| `DeployCLB` | `true` | Deploy a Classic Load Balancer with S3 access logging |
| `DeployALB` | `true` | Deploy an Application Load Balancer with all its log types to S3 and CloudWatch Logs |
| `DeployNLB` | `true` | Deploy a Network Load Balancer with access logs to S3 and CloudWatch Logs |
| `DeployIPv6` | `false` | Add IPv6 and send IPv6 client traffic (CLB does not support IPv6; use `DeployCLB=false`) |
| `ClbEmitInterval` | `5` | CLB log emit interval in minutes (`5` or `60`); with `60`, the first log file can take up to ~70 minutes to appear |

Cost: when `DeployALB` or `DeployNLB` is `true` the stack creates an AWS Private CA,
which costs about $0.55 per hour while it exists. Deploying CLB only
(`DeployALB=false DeployNLB=false`) avoids it.

Delete the stack when you are finished:

```bash
aws cloudformation delete-stack --stack-name elb-log-analysis-cli-test --region eu-west-1
```

## Dependencies

- **Python 3.12+**
- **boto3** (Apache-2.0) - AWS SDK; used for ELB API calls and for downloading logs from S3 and
  CloudWatch Logs.
- **pandas** (BSD-3-Clause) - data analysis; used for aggregation and percentile calculations.
- **tabulate** (MIT) - table formatting; used for the consistent `github`-style table output in
  all reports.

Their own dependencies (botocore, s3transfer, numpy, python-dateutil, urllib3, jmespath,
six) and the test dependency pytest are also permissively licensed (Apache-2.0, BSD or MIT).

Everything else uses the Python standard library (for example `gzip`, `os`, `datetime`,
`sys`, `argparse`, `random`). Keep the dependency footprint minimal: do not add new
third-party dependencies without discussion first.

Runtime dependencies are pinned to exact, tested versions in `requirements.txt`, and
development dependencies (adding `pytest`) in `requirements-dev.txt`. If you change or add
a dependency, update the pin, re-run the full test suite, and note the change in your pull
request.
