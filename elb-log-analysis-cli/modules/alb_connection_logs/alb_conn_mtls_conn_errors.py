TITLE = "mTLS and Connection Errors"

DESCRIPTION = """Shows mTLS and connection errors grouped by error reason, with over-time
distribution, per-node breakdown, and top affected clients per error type. Includes
certificate subject identification and dynamic troubleshooting guidance based on the
specific errors encountered."""

import gzip
import os
from collections import Counter
import pandas as pd
from tabulate import tabulate
from modules.alb_connection_logs.parser import parse_line, node_ip_from_filename, node_ip_from_line, minute_key


def _ranked(counter):
    """Rank a Counter by count, highest first, the same way value_counts does.

    Counter keeps first-seen order and the sort is stable, so count ties keep
    the order value_counts on the raw rows would give them.
    """
    return pd.Series(counter, dtype='int64').sort_values(ascending=False, kind='stable')


def run(log_dir, run_context=None):
    """Parse ALB connection logs and display mTLS and connection error details."""
    # Stream errors into per-table Counters so memory is bounded by the number
    # of unique keys (reasons, minutes, nodes, clients), not the line count.
    reason_tally = Counter()
    minute_tally = Counter()
    node_tally = Counter()
    client_tally = Counter()

    for filename in os.listdir(log_dir):
        if not filename.endswith('.log.gz'):
            continue
        filename_node = node_ip_from_filename(filename)
        with gzip.open(os.path.join(log_dir, filename), 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                fields = parse_line(line)
                if fields is None:
                    continue
                status = fields[10]
                if not status.startswith('Failed:'):
                    continue
                node = filename_node or node_ip_from_line(line) or 'unknown'
                error_reason = status.replace('Failed:', '')
                ts = fields[0]
                minute = minute_key(ts)
                if minute is None:
                    continue
                client_ip = fields[1]
                cert_subject = fields[7] if len(fields) > 7 and fields[7] != '-' else '-'
                reason_tally[error_reason] += 1
                minute_tally[minute] += 1
                node_tally[node] += 1
                client_tally[(error_reason, client_ip, cert_subject)] += 1

    if not reason_tally:
        print("\nNo connection errors found in the logs.")
        if run_context is None or run_context.interactive:
            input("\nPress Enter to go back to the report menu...")
        return

    clients = pd.DataFrame(
        [(reason, ip, cert, n) for (reason, ip, cert), n in client_tally.items()],
        columns=['error_reason', 'client_ip', 'cert_subject', 'count'],
    ).astype({'count': 'int64'})
    total = sum(reason_tally.values())

    print(f"\n{'='*60}")
    print(f"{TITLE}")
    print(f"{'='*60}")
    print(f"\n{DESCRIPTION}")
    print(f"\n{'─'*60}")

    # By error reason
    reason_ranked = _ranked(reason_tally)
    reason_counts = reason_ranked.reset_index()
    reason_counts.columns = ['Error Reason', 'Count']
    reason_counts['%'] = (reason_counts['Count'] / total * 100).round(1)

    print(f"\n  Count of errors by reason code:\n")
    print(tabulate(reason_counts.values.tolist(), headers=reason_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Over time
    time_counts = pd.Series(minute_tally, dtype='int64').sort_index()
    time_idx = pd.to_datetime(time_counts.index, format='%Y-%m-%dT%H:%M')
    time_counts.index = time_idx
    full_range = pd.date_range(start=time_idx.min(), end=time_idx.max(), freq='min')
    time_counts = time_counts.reindex(full_range, fill_value=0)
    time_table = [[ts.strftime('%Y-%m-%dT%H:%M'), count] for ts, count in time_counts.items()]

    print(f"\n{'─'*60}")
    print(f"\n  Errors over time:\n")
    print(tabulate(time_table, headers=['Minute (UTC)', 'Error Count'], tablefmt='github', showindex=False))

    # Per node
    node_counts = _ranked(node_tally).reset_index()
    node_counts.columns = ['ALB Node', 'Errors']
    node_counts['%'] = (node_counts['Errors'] / total * 100).round(1)

    print(f"\n{'─'*60}")
    print(f"\n  Per ALB node:\n")
    print(tabulate(node_counts.values.tolist(), headers=node_counts.columns.tolist(), tablefmt='github', showindex=False))

    # Top clients per error reason
    # Helper text per error type (unknown errors gracefully show table only)
    error_help = {
        'ClientCertMaxChainDepthExceeded': [
            '  ⚠️  Possible causes:',
            '  • The maximum client certificate chain depth has been exceeded',
            '',
            '  💡 Recommendations:',
            '  • Confirm the number of certificates in the client certificate chain presented to the ALB',
            '  • Inspect chain depth:',
            '    - Linux: openssl crl2pkcs7 -nocrl -certfile <client_cert.crt> | openssl pkcs7 -print_certs -noout | grep "subject" | wc -l',
            '    - Windows: certutil -dump <client_cert.crt>',
            '',
            '  📄 Documentation:',
            '  • ALB quotas - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html',
        ],
        'ClientCertMaxSizeExceeded': [
            '  ⚠️  Possible causes:',
            '  • The maximum client certificate size has been exceeded',
            '',
            '  💡 Recommendations:',
            '  • Verify the size of the client certificate file (Linux: du -h <client_cert.crt>)',
            '',
            '  📄 Documentation:',
            '  • ALB quotas - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html',
        ],
        'ClientCertCrlHit': [
            '  ⚠️  Possible causes:',
            '  • Client certificate has been revoked by the CA',
            '',
            '  💡 Recommendations:',
            '  • Review the CRL file in the EC2 TrustStore to confirm the client certificate is listed',
            '  • Identify the certificate from the leaf_client_cert_subject field in the connection log',
            '  • Renew the client certificate against the CA bundle used by the EC2 trust store',
            '',
            '  📄 Documentation:',
            '  • ALB mutual TLS authentication - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/mutual-authentication.html#view-trust-store',
        ],
        'ClientCertCrlProcessingError': [
            '  ⚠️  Possible causes:',
            '  • CRL processing error (failed to retrieve serial number, issuer, or CRL environment issue)',
            '',
            '  💡 Recommendations:',
            '  • Ensure the certificate meets mTLS prerequisites',
            '  • Ensure the CRL is not surpassing defined quotas',
            '  • If unresolved, open an AWS Support case with:',
            '    - curl -vvv -X <method> --cert <client_cert.crt> --key <key.pem> https://<alb-dns-name>',
            '    - Client certificate (NOT the private key) and connection logs',
            '',
            '  📄 Documentation:',
            '  • ALB mutual TLS authentication - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/mutual-authentication.html#mtls-for-awareness',
        ],
        'ClientCertUntrusted': [
            '  ⚠️  Possible causes:',
            '  • Client certificate is not issued by a CA present in the configured EC2 trust store',
            '',
            '  💡 Recommendations:',
            '  • Print client cert issuer: openssl crl2pkcs7 -nocrl -certfile <client_cert.crt> | openssl pkcs7 -print_certs -noout | grep -e "issuer" -e "subject"',
            '  • Print TrustStore subjects: openssl crl2pkcs7 -nocrl -certfile <ca_bundle.pem> | openssl pkcs7 -print_certs -noout | grep -e "subject"',
            '  • Confirm the client cert Issuer matches a Subject in the TrustStore bundle',
            '',
            '  📄 Documentation:',
            '  • Troubleshoot ALB mTLS client connection errors (re:Post) - https://repost.aws/knowledge-center/elb-alb-mtls-client-connection-errors',
        ],
        'ClientCertNotYetValid': [
            '  ⚠️  Possible causes:',
            '  • Client certificate is not yet valid (current time is before the NotBefore date)',
            '',
            '  💡 Recommendations:',
            '  • Check validity: openssl x509 -in <client_cert.crt> --text | grep -A 2 "Validity"',
            '  • Compare the "Not Before" date against the timestamp in the connection log',
            '  • Re-issue the client certificate using the CA bundle referenced by the EC2 trust store',
            '',
            '  📄 Documentation:',
            '  • Troubleshoot ALB mTLS client connection errors (re:Post) - https://repost.aws/knowledge-center/elb-alb-mtls-client-connection-errors',
        ],
        'ClientCertExpired': [
            '  ⚠️  Possible causes:',
            '  • Client certificate has expired (current time is after the NotAfter date)',
            '',
            '  💡 Recommendations:',
            '  • Check validity: openssl x509 -in <client_cert.crt> --text | grep -A 2 "Validity"',
            '  • Compare the "Not After" date against the timestamp in the connection log',
            '  • Re-issue the client certificate using the CA bundle referenced by the EC2 trust store',
            '',
            '  📄 Documentation:',
            '  • Troubleshoot ALB mTLS client connection errors (re:Post) - https://repost.aws/knowledge-center/elb-alb-mtls-client-connection-errors',
        ],
        'ClientCertTypeUnsupported': [
            '  ⚠️  Possible causes:',
            '  • Client certificate type is unsupported - only X.509v3 certificates are supported',
            '',
            '  💡 Recommendations:',
            '  • Check version: openssl x509 -in <client_cert.crt> --text | grep -A 3 "Version:"',
            '  • Ensure the version is "Version: 3"',
            '',
            '  📄 Documentation:',
            '  • ALB mutual TLS authentication - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/mutual-authentication.html',
        ],
        'ClientCertInvalid': [
            '  ⚠️  Possible causes:',
            '  • Client certificate is invalid (does not meet mTLS requirements)',
            '',
            '  💡 Recommendations:',
            '  • Validate: X.509v3, RSA 2K-8K or ECDSA secp256r1/secp384r1/secp521r1',
            '  • Supported signatures: SHA256/384/512 with RSA, EC, or RSASSA-PSS with MGF1',
            '',
            '  📄 Documentation:',
            '  • ALB mutual TLS authentication - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/mutual-authentication.html#mtls-for-awareness',
        ],
        'ClientCertPurposeInvalid': [
            '  ⚠️  Possible causes:',
            '  • Client certificate key usage or extended key usage does not permit client authentication',
            '',
            '  💡 Recommendations:',
            '  • Ensure the certificate includes "TLS Web Client Authentication" in Extended Key Usage',
            '',
            '  📄 Documentation:',
            '  • ALB connection log error reason codes - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-connection-logs.html#connection-error-reason-codes',
        ],
        'ClientCertRejected': [
            '  ⚠️  Possible causes:',
            '  • Client certificate was rejected by custom server validation (mTLS Passthrough mode)',
            '',
            '  💡 Recommendations:',
            '  • Check if the ALB listener uses mTLS in Passthrough or Verify mode',
            '  • In Passthrough mode, the ALB sends the cert to the target via HTTP headers',
            '  • Review application logs on the target to determine the rejection reason',
            '',
            '  📄 Documentation:',
            '  • ALB mutual TLS authentication - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/mutual-authentication.html',
        ],
        'UnmappedConnectionError': [
            '  ⚠️  Possible causes:',
            '  • A TLS negotiation failure occurred - common in non-mTLS scenarios',
            '  • Client uses a cipher or protocol not supported by the ALB security policy',
            '  • Client is terminating the connection prematurely or sending malformed TLS data',
            '',
            '  💡 Recommendations:',
            '  • Compare client TLS version/cipher against the ALB listener security policy',
            '  • Test with: openssl s_client -connect <ALB-DNS>:443 -tls1_2',
            '  • If persistent, open an AWS Support case with connection logs for the affected period',
            '',
            '  📄 Documentation:',
            '  • ALB security policies - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html',
            '  • Troubleshoot ELB SSL/TLS negotiation errors (re:Post) - https://repost.aws/knowledge-center/elb-ssl-tls-negotiation-errors',
        ],
    }

    for reason in reason_ranked.index:
        reason_df = clients[clients['error_reason'] == reason]
        top_clients = reason_df.groupby(['client_ip', 'cert_subject'])['count'].sum().reset_index(name='Count')
        top_clients = top_clients.sort_values('Count', ascending=False).head(10)
        top_clients.columns = ['Client IP', 'Certificate Subject', 'Count']
        print(f"\n{'─'*60}")
        print(f"\n  Top 10 Clients - {reason} ({reason_tally[reason]:,} errors):\n")
        print(tabulate(top_clients.values.tolist(), headers=top_clients.columns.tolist(), tablefmt='github', showindex=False))
        if reason in error_help:
            print()
            for line in error_help[reason]:
                print(line)

    if run_context is None or run_context.interactive:
        input("\nPress Enter to go back to the report menu...")
