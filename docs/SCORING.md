# Verdicts and network score

The CLI shows a verdict and one reason for each application. Every verdict
comes from a scan of the configured probe. The rules are packaged as
[`verdict_rules.yaml`](../client/netpassport/verdict_rules.yaml) using the
JSON-compatible syntax of YAML 1.2. [YAML 1.2.2 §1.2](https://yaml.org/spec/1.2.2/#12-yaml-history)

| Application | Required evidence |
| --- | --- |
| Git push over SSH | TCP port 22 |
| Email | At least one outgoing port from 25, 465, or 587, plus secure IMAP on port 993 |
| Video calls | UDP echo on port 3478, STUN, low packet loss, and low jitter |
| Exam portal | TCP port 443, probe DNS, and a matching TLS certificate |
| Web browsing | TCP port 443, probe DNS, a matching TLS certificate, and at least 1280 bytes of confirmed path MTU |

A verdict is `ok` when every requirement passes. A warning, missing check,
or skip on a required measurement makes the result `risky`. A failed
essential requirement makes the result `blocked`. STUN failure, degraded
packet quality, a low MTU, or observed system DNS interference are treated as
risk. System DNS is optional because it requires a matching test zone. For
alternative outgoing mail ports, all three ports must fail before a
blocked verdict, and a single successful port satisfies that requirement.
The first blocked reason takes precedence over earlier warnings.

Video calls use the packet loss and jitter statuses from the UDP quality
check. Older or incomplete records fall back to the overall quality status.
A confirmed MTU lower bound of at least 1280 bytes satisfies the web rule.
Some networks block ping, which leaves the MTU unmeasured. In that case only, a
completed `upload_throughput` check satisfies the web rule, because 128 KiB got
through over TCP. The upload never overrides an MTU problem that ping measured.
The score still gives `path_mtu` the credit for its own status.

## Score weights

| Measured capability | Points |
| --- | ---: |
| HTTPS TCP 443 | 18 |
| UDP latency, jitter, and loss | 14 |
| Probe DNS | 14 |
| Git SSH TCP 22 | 12 |
| TLS certificate | 12 |
| Media UDP echo | 8 |
| STUN Binding | 8 |
| Path MTU | 6 |
| Outgoing mail, best of TCP 25, 465, and 587 | 4 |
| Secure IMAP TCP 993 | 4 |
| **Total** | **100** |

The score uses check statuses. An `ok` result gets the full weight, a `warn`
gets half, and a failure, skip, or missing check gets zero. Sum all credits
and round down once. Duplicate results for the same named check use the most
cautious status. Other checks appear in the report and may inform verdicts.
Adding a failed check can only leave the score unchanged or lower it.
