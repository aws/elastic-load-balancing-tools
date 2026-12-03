TITLE = "TLS Certificate Usage"

DESCRIPTION = """Shows connection count per certificate ARN and per SNI domain name,
with top 10 clients that did not send a valid client hello or SNI extension."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate


def _ranked(counter):
    """Rank a Counter by count, highest first, the same way value_counts does.

    Counter keeps first-seen order and the sort is stable, so count ties keep
    the order value_counts on the raw rows would give them.
    """
    return pd.Series(counter, dtype='int64').sort_values(ascending=False, kind='stable')


def run(log_dir, run_context=None):
    """Parse NLB access logs and display TLS certificate usage."""
    # Stream logs into per-table Counters so memory is bounded by the number
    # of unique keys (certificates, domains, clients), not the total line count.
    cert_counts = Counter()
    domain_name_counts = Counter()
    no_cert_clients = Counter()
    no_sni_clients = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 22:
                    continue
                cert_arn = fields[12]
                domain_name = fields[17]
                client_ip = fields[5].rsplit(':', 1)[0]
                cert_counts[cert_arn] += 1
                domain_name_counts[domain_name] += 1
                if cert_arn == '-':
                    no_cert_clients[client_ip] += 1
                if domain_name == '-':
                    no_sni_clients[client_ip] += 1

    if not cert_counts:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    total = sum(cert_counts.values())
    counts = _ranked(cert_counts).reset_index()
    counts.columns = ['Certificate ARN', 'Connections']
    counts['%'] = (counts['Connections'] / total * 100).round(1)

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")
    print(f"\n  Certificates:\n")
    print("  📝 If no valid client hello message is sent, this value is set to -.\n")
    print(tabulate(counts, headers='keys', tablefmt='github', showindex=False))

    # Top 10 clients with no valid client hello
    if no_cert_clients:
        print(f"\n{'─'*60}")
        print(f"\n  Top 10 Clients That Did Not Send a Valid Client Hello (of {len(no_cert_clients):,} distinct, {sum(no_cert_clients.values()):,} connections):\n")
        top_clients = _ranked(no_cert_clients).head(10).reset_index()
        top_clients.columns = ['Client IP', 'Connections']
        print(tabulate(top_clients, headers='keys', tablefmt='github', showindex=False))

    # Domain names (SNI)
    print(f"\n{'─'*60}")
    print(f"\n  Domain Names (SNI):\n")
    print("  📝 If no valid client hello message is sent or the SNI extension")
    print("     is not present, this value is set to -.\n")
    domain_counts = _ranked(domain_name_counts).reset_index()
    domain_counts.columns = ['Domain Name', 'Connections']
    domain_counts['%'] = (domain_counts['Connections'] / total * 100).round(1)
    print(tabulate(domain_counts, headers='keys', tablefmt='github', showindex=False))

    # Top 10 clients with no SNI
    if no_sni_clients:
        print(f"\n{'─'*60}")
        print(f"\n  Top 10 Clients With No SNI Extension or No Valid Client Hello (of {len(no_sni_clients):,} distinct, {sum(no_sni_clients.values()):,} connections):\n")
        top_no_sni = _ranked(no_sni_clients).head(10).reset_index()
        top_no_sni.columns = ['Client IP', 'Connections']
        print(tabulate(top_no_sni, headers='keys', tablefmt='github', showindex=False))

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
