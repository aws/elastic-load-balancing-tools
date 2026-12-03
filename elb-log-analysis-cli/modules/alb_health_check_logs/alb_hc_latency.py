TITLE = "Latency Analysis"

DESCRIPTION = """Shows health check latency per target group: summary percentiles
(P99, P95, P90, P80, P50, MAX, AVG, MIN), over time per minute, and per target."""

import gzip
import os
import pandas as pd
from tabulate import tabulate
from modules.alb_health_check_logs.parser import minute_key


def run(log_dir, run_context=None):
    """Parse ALB health check logs and display latency analysis."""
    rows = []

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.strip().split(' ')
                if len(fields) < 8:
                    continue
                try:
                    latency = float(fields[2])
                except ValueError:
                    continue
                rows.append({
                    'target': fields[3],
                    'target_group': fields[4],
                    'latency': latency,
                    'timestamp': minute_key(fields[1]),
                })

    if not rows:
        print("\nNo health check entries found in log files.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(rows)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    def _stats_table(series):
        return [
            f"{series.quantile(0.99):.3f}",
            f"{series.quantile(0.95):.3f}",
            f"{series.quantile(0.90):.3f}",
            f"{series.quantile(0.80):.3f}",
            f"{series.quantile(0.50):.3f}",
            f"{series.max():.3f}",
            f"{series.mean():.3f}",
            f"{series.min():.3f}",
        ]

    headers = ['P99', 'P95', 'P90', 'P80', 'P50', 'MAX', 'AVG', 'MIN']

    # Latency by target group over time
    df['timestamp'] = pd.to_datetime(df['timestamp'], format='%Y-%m-%dT%H:%M', errors='coerce')
    # Lines with a malformed timestamp (NaT) still count in the summary and per
    # target tables but are left out of the over-time tables, so no NaT label can
    # reach a reindexed index.
    timed = df.dropna(subset=['timestamp'])
    if timed.empty:
        full_range = pd.DatetimeIndex([])
    else:
        full_range = pd.date_range(timed['timestamp'].min(), timed['timestamp'].max(), freq='min')

    for tg in sorted(df['target_group'].unique()):
        tg_df = df[df['target_group'] == tg]

        # Summary percentiles for this target group
        print(f"\n{'─'*60}")
        print(f"\n  Target Group: {tg} (seconds)\n")
        print(f"  Summary:\n")
        tg_summary = [_stats_table(tg_df['latency'])]
        print(tabulate(tg_summary, headers=headers, tablefmt='github', showindex=False))

        # Over time
        ot = tg_df.dropna(subset=['timestamp']).groupby('timestamp')['latency'].agg(
            P99=lambda x: x.quantile(0.99),
            P95=lambda x: x.quantile(0.95),
            P90=lambda x: x.quantile(0.90),
            P80=lambda x: x.quantile(0.80),
            P50=lambda x: x.quantile(0.50),
            MAX='max',
            AVG='mean',
            MIN='min',
        )
        # Minutes with no health checks have no latency: show '-' rather than 0.
        ot = ot.reindex(full_range)
        ot.index = ot.index.strftime('%Y-%m-%dT%H:%M')
        # None cells print as '-' (missingval) while keeping numeric alignment.
        ot = ot.round(3).astype(object).where(ot.notna(), None)

        print(f"\n  Over Time:\n")
        print(tabulate(ot, headers=['Time (UTC)'] + list(ot.columns), tablefmt='github', showindex=True, missingval='-'))

        # Per target
        print(f"\n  By Target:\n")
        target_table = []
        for name, group in tg_df.groupby('target'):
            target_table.append([name] + _stats_table(group['latency']))
        print(tabulate(target_table, headers=['Target'] + headers, tablefmt='github', showindex=False))

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
