TITLE = "Top Client Talkers"

DESCRIPTION = """Ranks client IPs by request count to identify the heaviest traffic sources,
overall and per target group. IPs with a high percentage of total requests may indicate
aggressive clients, scrapers, misconfigured retry logic, or carrier grade NAT (CGNAT)
where many users share a single public IP address."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate
from modules.alb_access_logs.parser import parse_line


def run(log_dir, run_context=None, top_n=20):
    """Analyse ALB logs for top client IPs by request count."""
    # Stream logs into a Counter keyed by (client_ip, target_group) so memory
    # is bounded by the number of unique pairs, not the total line count. pandas
    # then does the grouping/ranking on the small aggregated set below.
    pair_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = parse_line(line)
                if fields is None:
                    continue
                client_ip = fields[3].rsplit(':', 1)[0]
                tg_arn = fields[16]
                tg_name = tg_arn.split(':')[-1] if ':' in tg_arn else tg_arn
                pair_counts[(client_ip, tg_name)] += 1

    df = pd.DataFrame(
        [(ip, tg, n) for (ip, tg), n in pair_counts.items()],
        columns=['client_ip', 'target_group', 'count'],
    ).astype({'count': 'int64'})
    total = int(df['count'].sum())
    overall = df.groupby('client_ip')['count'].sum().nlargest(top_n).reset_index()
    overall.columns = ['Client IP', 'Requests']
    overall['% of Total'] = (overall['Requests'] / total * 100).round(1) if total else 0.0

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(f"\n  Top {top_n} client talkers - overall ({total:,} total requests)\n")
    print(tabulate(overall.values.tolist(), headers=overall.columns.tolist(), tablefmt='github', showindex=False))

    # Per target group breakdown
    target_groups = df['target_group'].unique()
    if len(target_groups) > 1:
        for tg in sorted(target_groups):
            tg_df = df[df['target_group'] == tg]
            tg_total = int(tg_df['count'].sum())
            tg_counts = tg_df.groupby('client_ip')['count'].sum().nlargest(top_n).reset_index()
            tg_counts.columns = ['Client IP', 'Requests']
            tg_counts['% of TG'] = (tg_counts['Requests'] / tg_total * 100).round(1) if tg_total else 0.0
            print(f"\n{'─'*60}")
            print(f"\n  Top {top_n} client talkers - target group {tg} ({tg_total:,} total requests)\n")
            print(tabulate(tg_counts.values.tolist(), headers=tg_counts.columns.tolist(), tablefmt='github', showindex=False))

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
