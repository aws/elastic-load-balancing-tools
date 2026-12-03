TITLE = "TLS Alerts"

DESCRIPTION = """Shows incoming TLS alerts sent by clients to the NLB. Displays alert code
distribution, alert count and total connections per destination, and top 10 clients
per alert code with an explanation of what each alert means."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate

TLS_ALERT_CODES = {
    '0': ('close_notify', 'Client gracefully closed the connection.'),
    '10': ('unexpected_message', 'Client received an unexpected message type.'),
    '20': ('bad_record_mac', 'Record MAC verification failed - possible network corruption.'),
    '40': ('handshake_failure', 'No shared cipher suite or protocol version between client and server.'),
    '42': ('bad_certificate', 'Client rejected the server certificate as malformed or invalid.'),
    '43': ('unsupported_certificate', 'Certificate type is not supported by the client.'),
    '44': ('certificate_revoked', 'Client detected the certificate has been revoked.'),
    '45': ('certificate_expired', 'Client detected the certificate has expired.'),
    '46': ('certificate_unknown', 'Client rejected the certificate for an unspecified reason.'),
    '47': ('illegal_parameter', 'A handshake parameter was out of range or inconsistent.'),
    '48': ('unknown_ca', 'Client does not trust the CA that signed the server certificate.'),
    '50': ('decode_error', 'Message could not be decoded - malformed or truncated.'),
    '51': ('decrypt_error', 'Cryptographic operation failed (e.g., signature verification).'),
    '70': ('protocol_version', 'Client does not support the TLS version offered by the server.'),
    '71': ('insufficient_security', 'Server cipher suites do not meet client minimum security requirements.'),
    '80': ('internal_error', 'Internal error unrelated to the peer - client-side failure.'),
    '86': ('inappropriate_fallback', 'Client attempted a protocol downgrade that was rejected.'),
    '90': ('user_canceled', 'Client canceled the handshake for a non-protocol reason.'),
    '112': ('unrecognized_name', 'SNI hostname not recognized - no matching certificate or virtual host.'),
    '113': ('bad_certificate_status_response', 'OCSP stapling response was invalid or missing.'),
    '120': ('no_application_protocol', 'No shared ALPN protocol between client and server.'),
}


def run(log_dir, run_context=None):
    """Parse NLB access logs and display TLS alert analysis."""
    # Stream alerts into a Counter keyed by (alert, client_ip, destination) so
    # memory is bounded by the number of unique keys, not the total line count.
    # Counter keeps first-seen order, so the stable ranking below breaks count
    # ties exactly as value_counts on the raw rows would.
    alert_key_counts = Counter()

    dest_total = {}

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = line.split(' ')
                if len(fields) < 22:
                    continue
                dest = fields[6]
                dest_total[dest] = dest_total.get(dest, 0) + 1
                alert = fields[11]
                if alert == '-':
                    continue
                alert_key_counts[(alert, fields[5].rsplit(':', 1)[0], dest)] += 1

    if not alert_key_counts:
        print("\nNo TLS alerts found in log files.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    df = pd.DataFrame(
        [(alert, ip, dest, n) for (alert, ip, dest), n in alert_key_counts.items()],
        columns=['alert', 'client_ip', 'destination', 'count'],
    ).astype({'count': 'int64'})
    total = int(df['count'].sum())

    def _ranked(data, column):
        """Count per value of column, highest first, as value_counts would."""
        return data.groupby(column, sort=False)['count'].sum().sort_values(ascending=False, kind='stable')

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")

    # Alert distribution
    print(f"\n{'─'*60}")
    print(f"\n  TLS Alert Distribution ({total:,} alerts):\n")
    alert_counts = _ranked(df, 'alert').reset_index()
    alert_counts.columns = ['Alert Code', 'Count']
    alert_counts['%'] = (alert_counts['Count'] / total * 100).round(1)
    alert_counts['Description'] = alert_counts['Alert Code'].map(
        lambda c: TLS_ALERT_CODES[c][0] if c in TLS_ALERT_CODES else 'unknown')
    alert_counts = alert_counts[['Alert Code', 'Description', 'Count', '%']]
    print(tabulate(alert_counts, headers='keys', tablefmt='github', showindex=False))

    # Alerts and total connections per destination
    print(f"\n{'─'*60}")
    print(f"\n  TLS Alerts by Destination:\n")
    dest_alerts = _ranked(df, 'destination').reset_index()
    dest_alerts.columns = ['Destination', 'Alerts']
    dest_alerts['Total Connections'] = dest_alerts['Destination'].map(dest_total)
    dest_alerts['Alert %'] = (dest_alerts['Alerts'] / dest_alerts['Total Connections'] * 100).round(1)
    print(tabulate(dest_alerts, headers='keys', tablefmt='github', showindex=False))

    # Top 10 clients per alert code
    for alert_code in alert_counts['Alert Code']:
        subset = df[df['alert'] == alert_code]
        name, meaning = TLS_ALERT_CODES.get(alert_code, ('unknown', 'Unknown alert code.'))
        client_ranked = _ranked(subset, 'client_ip')
        print(f"\n{'─'*60}")
        print(f"\n  Top 10 Clients - Alert {alert_code} ({name}) (of {len(client_ranked):,} distinct, {int(subset['count'].sum()):,} alerts):\n")
        print(f"  {meaning}\n")
        top_clients = client_ranked.head(10).reset_index()
        top_clients.columns = ['Client IP', 'Count']
        print(tabulate(top_clients, headers='keys', tablefmt='github', showindex=False))

    print(f"\n{'─'*60}")
    print()
    print("  📄 Documentation:")
    print("  • IANA TLS Alert Registry - https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-6")

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
