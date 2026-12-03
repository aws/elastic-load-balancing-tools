TITLE = "TLS Version and Cipher Distribution"

DESCRIPTION = """Shows connection count per TLS protocol version and per cipher suite.
Helps identify clients using deprecated TLS versions or weak ciphers that may need
to be migrated."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate


def run(log_dir, run_context=None):
    """Parse NLB access logs and display TLS version and cipher distribution."""
    # Stream logs into a Counter keyed by (tls_version, cipher, client_ip) so
    # memory is bounded by the number of unique keys, not the total line count.
    # Counter keeps first-seen order, so the pandas ranking below breaks count
    # ties exactly as value_counts on the raw rows would.
    key_counts = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 22:
                    continue
                key_counts[(fields[15], fields[14], fields[5].rsplit(':', 1)[0])] += 1

    if not key_counts:
        print("\nNo valid log entries found.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(
        [(ver, cipher, ip, n) for (ver, cipher, ip), n in key_counts.items()],
        columns=['tls_version', 'cipher', 'client_ip', 'count'],
    ).astype({'count': 'int64'})

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    # TLS version and cipher combinations
    print(f"\n{'─'*60}")
    valid = df[(df['tls_version'] != '-') & (df['cipher'] != '-')]
    valid_total = int(valid['count'].sum())
    print(f"\n  TLS Version/Cipher ({valid_total:,} successful negotiations):\n")
    combo = valid.groupby(['tls_version', 'cipher'])['count'].sum().reset_index(name='Connections')
    combo = combo.sort_values('Connections', ascending=False).reset_index(drop=True)
    combo['%'] = (combo['Connections'] / valid_total * 100).round(1)
    combo.columns = ['TLS Version', 'Cipher', 'Connections', '%']
    print(tabulate(combo, headers='keys', tablefmt='github', showindex=False))

    print()
    print("  📄 Documentation:")
    print("  • OpenSSL to IANA cipher name mapping - https://testssl.sh/openssl-iana.mapping.html")

    print(f"\n{'─'*60}")

    combos = list(zip(combo['TLS Version'], combo['Cipher']))

    def _print_top_clients(ver, cipher):
        """Print the top 20 clients for a single TLS version/cipher combo.

        Shared by the interactive menu and the non-interactive drill-down so
        both code paths render identical output.
        """
        subset = valid[(valid['tls_version'] == ver) & (valid['cipher'] == cipher)]
        client_ranked = (subset.groupby('client_ip', sort=False)['count'].sum()
                         .sort_values(ascending=False, kind='stable'))
        top_clients = client_ranked.head(20).reset_index()
        top_clients.columns = ['Client IP', 'Connections']
        print(f"\n{'─'*60}")
        print(f"\n  Top 20 Clients - {ver} / {cipher} (of {len(client_ranked):,} distinct, {int(client_ranked.sum()):,} connections):\n")
        print(tabulate(top_clients, headers='keys', tablefmt='github', showindex=False))

    # Non-interactive drill-down: show the top clients for one named combo, or
    # for every version/cipher combo present in the data. The target is matched
    # against the cipher, the version, or the "version / cipher" menu label so a
    # caller can name it in any of the forms shown interactively.
    if run_context is not None and not run_context.interactive:
        if run_context.drill_down is not None:
            targets = [(ver, cipher) for (ver, cipher) in combos
                       if run_context.drill_down in (cipher, ver, f"{ver}/{cipher}", f"{ver} / {cipher}")]
            if not targets:
                print(f"\nNo TLS version/cipher available for drill-down target: {run_context.drill_down}")
                return
        else:
            targets = combos
        for ver, cipher in targets:
            _print_top_clients(ver, cipher)
        return

    while True:
        print(f"\n  Drill down to see top 20 clients for a Version/Cipher:\n")
        for i, (ver, cipher) in enumerate(combos, 1):
            print(f"  {i}. {ver} / {cipher}")

        choice = input("\n🔍 Select a number, or press Enter to go back: ").strip()
        if not choice:
            return

        if choice.isdigit() and 1 <= int(choice) <= len(combos):
            ver, cipher = combos[int(choice) - 1]
            _print_top_clients(ver, cipher)
        else:
            print("Invalid selection.")
