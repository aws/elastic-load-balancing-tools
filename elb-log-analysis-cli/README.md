# ELB Log Analysis CLI

A Python CLI tool for downloading and analysing Elastic Load Balancer logs (CLB, ALB and NLB access logs, plus ALB connection and health check logs). Built by AWS Support Engineering.

## What is this?

Elastic Load Balancer (CLB/ALB/NLB) products generate log files to help customers understand their traffic and troubleshoot issues. While AWS documents how to query these logs using Athena, getting set up is an involved process and the queries are single-dimension without the ability to present multi-dimensional insights.

ELB Log Analysis fills this gap by providing a curated library of report modules that automatically download and analyse ELB logs without needing customers to build their own parsing scripts. The tool supports ALB access logs, ALB connection logs, ALB health check logs, CLB access logs, and NLB access logs - each with multiple report modules covering traffic analysis, error investigation, latency diagnostics, and more.

## How it works

1. Select your load balancer type and region
2. The tool lists all load balancers with logging enabled for that log type
3. Pick the target load balancer and enter the problem timestamp (UTC)
4. Logs are downloaded from S3 or CloudWatch Logs (whichever the load balancer delivers to) for a configurable time window (default ±15 minutes)
5. Choose from available report modules to analyse the downloaded logs
6. Run multiple reports on the same cached logs without re-downloading

Downloaded logs are cached in a temporary directory and reused across report runs within a session:

- **Linux / macOS:** `/tmp/elb-log-analysis-cli/`
- **Windows:** `%TEMP%\elb-log-analysis-cli\`

Use the "Delete cached log files" option in the main menu to clear the cache.

Cached logs can contain client IP addresses, request URLs and user agents. The cache folders
are created readable only by your user; delete the cache when you no longer need it.

## Prerequisites

- Python 3.12+ (Windows 10/11, macOS, or Linux)
- AWS credentials configured (for example with `aws configure` or `aws sso login`) that have access to:
  - `elasticloadbalancing:DescribeLoadBalancers`
  - `elasticloadbalancing:DescribeLoadBalancerAttributes`
  - `s3:ListBucket` and `s3:GetObject` on the logging bucket
  - `sts:GetCallerIdentity` (for CLB log discovery)
  - `logs:DescribeDeliverySources`, `logs:DescribeDeliveries`, `logs:GetDeliveryDestination`, and `logs:FilterLogEvents` (for NLB and ALB CloudWatch Logs delivery)

A minimal policy that covers every log type and source:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ElbLogAnalysisCliReadOnly",
      "Effect": "Allow",
      "Action": [
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeLoadBalancerAttributes",
        "sts:GetCallerIdentity",
        "s3:ListBucket",
        "s3:GetObject",
        "logs:DescribeDeliverySources",
        "logs:DescribeDeliveries",
        "logs:GetDeliveryDestination",
        "logs:FilterLogEvents"
      ],
      "Resource": "*"
    }
  ]
}
```

## Setup

Linux / macOS:

```bash
git clone https://github.com/aws/elastic-load-balancing-tools.git
cd elastic-load-balancing-tools/elb-log-analysis-cli
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Windows:

```powershell
git clone https://github.com/aws/elastic-load-balancing-tools.git
cd elastic-load-balancing-tools\elb-log-analysis-cli
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

Linux / macOS:

```bash
source venv/bin/activate
python3 elb_log_analysis.py
```

Windows:

```powershell
venv\Scripts\activate
python elb_log_analysis.py
```

The CLI will prompt you for:
1. AWS region
2. Load balancer type (CLB access logs, ALB access logs, ALB connection logs, ALB health check logs, or NLB access logs)
3. Select from load balancers with logging enabled
4. Problem timestamp in ISO format UTC (e.g., `2024-03-15T14:30:00`)
5. Time padding in minutes (default: ±15 minutes)
6. Report type (can run multiple reports on the same logs)

## Non-Interactive / Scripted Usage

Running with no arguments launches the interactive menu described above. Supplying any
argument switches the tool into non-interactive mode, suitable for scripts and AI agents.
In this mode nothing ever prompts for input: drill-downs run automatically (all by default,
or a single named target), and the tool exits with a status code rather than looping.

### Flag reference

| Flag | Description |
|------|-------------|
| `--region REGION` | AWS region (e.g., `us-east-1`). Required for discovery and download (omit for `--list-reports`, and for `--use-cache` replays which read logs locally). |
| `--lb-type TYPE` | Log type. One of `clb_access`, `alb_access`, `alb_connection`, `alb_health_check`, `nlb_access`. Required. |
| `--lb-name NAME` | Target load balancer. For ALB and NLB use the resource path, e.g. `app/my-alb/50dc6c495c0c9188` or `net/my-nlb/c6e77e28c25b2234` (as shown by `--list-lbs`); for CLB use its name. Required unless listing. |
| `--source {s3\|cloudwatch}` | Log source. Optional; if omitted the first available source is chosen (S3 first, then CloudWatch) and the choice is printed. |
| `--timestamp ISO_UTC` | Problem timestamp, e.g. `2024-03-15T14:30:00`. Required unless `--use-cache`. |
| `--padding MINUTES` | Time window padding around the timestamp, `0` to `1440` (±24 hours). Optional, default `15`. |
| `--report {N\|all}` | Report registry key (see `--list-reports`), or `all`. Repeatable to run a subset. |
| `--drill-down VALUE` | Drill-down target for reports that support it. Optional; default runs all drill-downs for bounded targets (4xx and 5xx status codes, nodes, target groups; name a code such as `200` to break down other codes). High-cardinality targets (client IP) are skipped unless you pass an explicit value. For client-IP drill-downs, IPv6 is accepted in any common form (bracketed `[2001:db8::1]`, bracketed with port `[2001:db8::1]:443`, uppercase, or expanded), as is IPv4 with a port. |
| `--use-cache {latest\|FOLDER}` | Reuse a cached session instead of downloading: `latest` or an explicit session folder name. |
| `--list-lbs` | List load balancers with logging enabled and their available sources, then exit. |
| `--list-reports` | List the reports available for `--lb-type`, then exit. |

Exit codes:

| Code | Meaning |
|------|---------|
| `0` | Success (reports ran, or a list was printed). |
| `1` | Operational error: unknown `--lb-type` or `--report`, LB / source / logs not found, an AWS error (including an unreachable endpoint, missing profile or expired SSO session), or one or more reports failed. A failed report prints `❌ Report "<title>" failed: ...`, the remaining reports still run, and a final `N of M report(s) failed.` line is printed. In interactive mode, end of input (Ctrl+D, or piped answers running out) prints `Input ended; exiting.` and exits `1`. |
| `2` | Argument error: a required argument for the chosen path is missing, or a value is invalid (for example `--padding` outside `0` to `1440`). |
| `130` | Cancelled with Ctrl+C. Prints `Cancelled.`; an interrupted download is discarded, never reused. |

### Examples

Run a single report (Response Code Analysis) for an ALB:

```bash
python3 elb_log_analysis.py \
  --region us-east-1 --lb-type alb_access --lb-name app/my-alb/50dc6c495c0c9188 \
  --timestamp 2024-03-15T14:30:00 --report 3
```

Run every report for an ALB (source auto-selected and printed):

```bash
python3 elb_log_analysis.py \
  --region us-east-1 --lb-type alb_access --lb-name app/my-alb/50dc6c495c0c9188 \
  --timestamp 2024-03-15T14:30:00 --report all
```

Reuse the most recent cached session and run every report (no download):

```bash
python3 elb_log_analysis.py \
  --region us-east-1 --lb-type alb_access --lb-name app/my-alb/50dc6c495c0c9188 \
  --use-cache latest --report all
```

## Performance and memory

Most reports keep only running counts, so their memory use stays at around 80-90 MB however many logs are analysed. Reports that calculate latency percentiles (Latency Analysis, TLS Handshake Latency, Connection Duration, Health Check Latency) need every value in memory: plan for roughly 3 MB of RAM per MB of uncompressed log data (measured: about 385 MB for 100 MB of CLB logs and 690 MB for 200 MB). For very busy load balancers, use a smaller `--padding` to limit the time window.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for instructions on adding new report modules and load balancer types.

## Available Reporting Modules

### ALB Access Logs

| Report | Description |
|--------|-------------|
| Latency Analysis | Shows P99/P80/P50 latency over time for all three processing times, and allows filtering by threshold to identify which endpoints and targets are experiencing slow responses. |
| Average Payload Size | Shows average request (received) and response (sent) payload sizes, plus estimated throughput per second. Helps identify unexpectedly large payloads that may contribute to latency or bandwidth issues. |
| Request Count Over Time | Shows request count per ALB node per minute to identify front-end request imbalance. If one node is handling significantly more traffic than others, this can impact workload performance and the load balancer's ability to scale effectively. You can also filter by client IP address to see how that client's traffic is distributed across load balancer nodes. |
| Response Code Analysis | Breaks down ELB and target status code pairs to identify error patterns. Shows which errors originate from the ALB itself vs the backend targets, a per-node breakdown of ALB-generated errors, and an over-time view of ALB-generated response codes. Offers drill-down into any status code found in the logs: a detailed dedicated HTTP analysis report where one exists, otherwise a generic breakdown (over-time, per-node, top requests, top clients, and per-target distribution) for codes not otherwise catered for (e.g. 404 and other target-generated codes). |
| Target Request Distribution | Shows request distribution across targets, overall and per target group. Uneven distribution may indicate sticky sessions, AZ imbalance, or unhealthy targets causing traffic to concentrate on fewer backends. |
| Time Range Summary | Shows the first and last request_creation_time found in the ALB access logs, the duration covered, and the load balancer node IPs that produced log files. |
| Top Client Talkers | Ranks client IPs by request count to identify the heaviest traffic sources, overall and per target group. IPs with a high percentage of total requests may indicate aggressive clients, scrapers, misconfigured retry logic, or carrier grade NAT (CGNAT) where many users share a single public IP address. |

#### ALB Access Logs - status code drill-downs

These reports are not in the report menu. Open them from **Response Code Analysis**, which offers a drill-down for each status code found in the logs, or run one directly with `--report 3 --drill-down <code>` (for example `--drill-down 502`).

| Report | Description |
|--------|-------------|
| HTTP 400 Analysis | Investigates HTTP 400 (Bad Request) errors separated by origin. Shows ALB-generated 400s (target status -) and target-generated 400s separately, each with over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 401 Analysis | Investigates HTTP 401 (Unauthorized) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 403 Analysis | Investigates HTTP 403 (Forbidden) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 405 Analysis | Investigates HTTP 405 (Method Not Allowed) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 408 Analysis | Investigates HTTP 408 (Request Timeout) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 413 Analysis | Investigates HTTP 413 (Payload Too Large) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 414 Analysis | Investigates HTTP 414 (URI Too Long) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 460 Analysis | Investigates HTTP 460 (Client Closed Connection) errors. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 463 Analysis | Investigates HTTP 463 (X-Forwarded-For Too Many IPs) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 464 Analysis | Investigates HTTP 464 (Incompatible Protocol) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 500 Analysis | Investigates HTTP 500 (Internal Server Error) errors separated by origin. Shows ALB-generated 500s (target status -) and target-generated 500s separately, each with over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 501 Analysis | Investigates HTTP 501 (Not Implemented) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 502 Analysis | Investigates HTTP 502 (Bad Gateway) errors separated by origin. Shows ALB-generated 502s (target status -) and target-generated 502s separately, each with over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 503 Analysis | Investigates HTTP 503 (Service Unavailable) errors separated by origin. Shows ALB-generated 503s (target status -) and target-generated 503s separately, each with over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 504 Analysis | Investigates HTTP 504 (Gateway Timeout) errors separated by origin. Shows ALB-generated 504s (target status -) and target-generated 504s separately, each with over-time breakdown, per-node distribution, top requests, and top clients. For ALB-generated 504s it also reports the request-to-error elapsed time (time minus request_creation_time): MAX and MIN delta plus the share of errors that are sub-second, in the ~10-second bucket, and in the most common bucket, to help distinguish the connection idle timeout being reached from an immediate target rejection. |
| HTTP 505 Analysis | Investigates HTTP 505 (Version Not Supported) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 507 Analysis | Investigates HTTP 507 (Insufficient Storage) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |
| HTTP 561 Analysis | Investigates HTTP 561 (Unauthorized - IdP Error) errors generated by the ALB. Shows over-time breakdown, per-node distribution, top requests, and top clients. |

### ALB Connection Logs

| Report | Description |
|--------|-------------|
| Connection Count Over Time | Shows total connection count per minute with optional per-node drill-down. Helps identify connection spikes or drops and whether they are isolated to specific ALB nodes. |
| mTLS and Connection Errors | Shows mTLS and connection errors grouped by error reason, with over-time distribution, per-node breakdown, and top affected clients per error type. Includes certificate subject identification and dynamic troubleshooting guidance based on the specific errors encountered. |
| Time Range Summary | Shows the first and last timestamps found in the ALB connection logs, the duration covered, and the load balancer node IPs that produced log files. |
| TLS Handshake Latency | Shows TLS handshake latency percentiles, latency over time, per-node breakdown, and per TLS version/cipher analysis. Identifies the slowest clients and helps detect node-specific issues, cipher performance differences, or time-correlated latency spikes. |
| Top Talking Clients | Ranks client IPs by connection count to identify the heaviest connection sources. IPs with a high percentage of total connections may indicate aggressive clients, connection storms, misconfigured retry logic, or carrier grade NAT (CGNAT) where many users share a single public IP address. |

### ALB Health Check Logs

| Report | Description |
|--------|-------------|
| Failure Rate Over Time | Shows health check failure counts per ALB node over time, then pass/fail counts and failure rate per minute per target group. Offers drill-down to a specific target with failure reason counts, pass/fail over time, and helper text. Gaps are filled with zeros to highlight periods with no health check activity. |
| Failure Summary | Summarises health check failures by ALB node, target, target group, and reason code. Shows target-generated status codes for ResponseCodeMismatch failures. Includes dynamic helper text with causes and recommendations for each failure reason found in the logs. |
| Latency Analysis | Shows health check latency per target group: summary percentiles (P99, P95, P90, P80, P50, MAX, AVG, MIN), over time per minute, and per target. |
| Time Range Summary | Shows the first and last timestamps found in the ALB health check logs, the duration covered, total check count, and the load balancer node IPs that produced log files. |

### CLB Access Logs

| Report | Description |
|--------|-------------|
| Backend Distribution | Shows request distribution across backend instances. Uneven distribution may indicate sticky sessions, AZ imbalance, or unhealthy targets causing traffic to concentrate on fewer backends. |
| Latency Analysis | Shows P99/P80/P50 latency over time for all three processing times, and allows filtering by a backend_processing_time threshold to identify which requests and backends are experiencing slow responses. |
| Average Payload Size | Shows average request (received) and response (sent) payload sizes, plus estimated throughput per second. Helps identify unexpectedly large payloads that may contribute to latency or bandwidth issues. |
| Request Count Over Time | Shows request count per CLB node per minute to identify front-end imbalance. If one node is handling significantly more traffic than others, it may indicate DNS caching, sticky clients, or AZ imbalance. Optionally filter by a specific client IP to see how that client's traffic is distributed across nodes. |
| Response Code Analysis | Breaks down ELB and backend status code pairs to identify error patterns. Shows which errors originate from the ELB itself vs the backend targets, a per-node breakdown of ELB-generated errors, and an over-time view of ELB-generated response codes. Offers drill-down into any status code found in the logs: a detailed dedicated HTTP analysis report where one exists, otherwise a generic breakdown (over-time, per-node, top requests, top clients, and per-backend distribution) for codes not otherwise catered for (e.g. 404 and other backend-generated codes). |
| Time Range Summary | Shows the first and last timestamps found in the CLB access logs, the duration covered, and the load balancer node IPs that produced log files. |
| Top Client Talkers | Ranks client IPs by request count to identify the heaviest traffic sources. IPs with a high percentage of total requests may indicate aggressive clients, scrapers, misconfigured retry logic, or carrier grade NAT (CGNAT) where many users share a single public IP address. |

#### CLB Access Logs - status code drill-downs

These reports are not in the report menu. Open them from **Response Code Analysis**, which offers a drill-down for each status code found in the logs, or run one directly with `--report 3 --drill-down <code>` (for example `--drill-down 502`).

| Report | Description |
|--------|-------------|
| HTTP 400 Analysis | Investigates HTTP 400 (Bad Request) errors separated by origin. Shows ELB-generated 400s (backend status 0) and backend-generated 400s separately, each with over-time breakdown, per-node distribution, top URLs, and top clients. |
| HTTP 405 Analysis | Investigates HTTP 405 (Method Not Allowed) errors separated by origin. Shows ELB-generated 405s (backend status 0) and backend-generated 405s separately, each with over-time breakdown, per-node distribution, top URLs, and top clients. |
| HTTP 408 Analysis | Investigates HTTP 408 (Request Timeout) errors separated by origin. Shows ELB-generated 408s (backend status 0) and backend-generated 408s separately, each with over-time breakdown, per-node distribution, top URLs, and top clients. |
| HTTP 502 Analysis | Investigates HTTP 502 (Bad Gateway) errors separated by origin. Shows ELB-generated 502s (backend status 0) and backend-generated 502s separately, each with over-time breakdown, per-node distribution, top URLs, and top clients. |
| HTTP 503 Analysis | Investigates HTTP 503 (Service Unavailable) errors separated by origin. Shows ELB-generated 503s (backend status 0) and backend-generated 503s separately, each with over-time breakdown, per-node distribution, top URLs, and top clients. |
| HTTP 504 Analysis | Investigates HTTP 504 (Gateway Timeout) errors separated by origin. Shows ELB-generated 504s (backend status 0) and backend-generated 504s separately, each with over-time breakdown, per-node distribution, top URLs, and top clients. |

### NLB Access Logs

| Report | Description |
|--------|-------------|
| Connection Duration | Shows connection time percentiles (P99, P80, P50, MAX, AVG, MIN) per NLB endpoint. Connection time is the total time from TCP connection to closure, in milliseconds. |
| Front-end Imbalance | Shows new TLS connection count per NLB endpoint (IP:port) using the tls_connection_creation_time field to identify front-end imbalance. If one NLB endpoint is handling significantly more new TLS connections than others, it may indicate DNS caching. You can also filter by client IP address to see how that client's connections are distributed across NLB endpoints. |
| Time Range Summary | Shows the first and last timestamps found in the NLB access logs, the duration covered, total connection count, and the load balancer endpoint IPs. |
| TLS Alerts | Shows incoming TLS alerts sent by clients to the NLB. Displays alert code distribution, alert count and total connections per destination, and top 10 clients per alert code with an explanation of what each alert means. |
| TLS Certificate Usage | Shows connection count per certificate ARN and per SNI domain name, with top 10 clients that did not send a valid client hello or SNI extension. |
| TLS Handshake Latency | Shows TLS handshake time percentiles per NLB destination, per TLS version/cipher combination, and top 20 clients by average handshake time. Helps identify clients or configurations causing slow TLS negotiations. |
| TLS Version and Cipher Distribution | Shows connection count per TLS protocol version and per cipher suite. Helps identify clients using deprecated TLS versions or weak ciphers that may need to be migrated. |
| Top Talker Client IPs | Ranks client IPs by connection count to identify the heaviest traffic sources. IPs with a high percentage of total connections may indicate aggressive clients, scrapers, misconfigured retry logic, or carrier grade NAT (CGNAT). |

