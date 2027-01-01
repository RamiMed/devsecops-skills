#!/usr/bin/env python3
"""Error budget and multi-window burn-rate alerts for an availability SLO. Stdlib only.

Usage: slo_calc.py --slo 99.9 [--window-days 30]
       slo_calc.py --slo 99.9 --service checkout --total 'http_requests_total{job="checkout"}' \\
                   --errors 'http_requests_total{job="checkout",code=~"5.."}' > rules.yml
With --service, prints Prometheus recording and alerting rules on standard output.
Selectors are counters, without rate() or a range.
"""
import argparse
import re
import sys

# (share of the budget burnt, long window, its hours, short window, severity)
TIERS = [(0.02, "1h", 1, "5m", "page"), (0.05, "6h", 6, "30m", "page"), (0.10, "3d", 72, "6h", "ticket")]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--slo", type=float, required=True, help="objective in percent, e.g. 99.9")
    parser.add_argument("--window-days", type=int, default=30)
    parser.add_argument("--service")
    parser.add_argument("--total", help="selector counting all valid events")
    parser.add_argument("--errors", help="selector counting bad events")
    args = parser.parse_args()
    if not 0 < args.slo < 100 or args.window_days < 7:
        parser.error("--slo must be between 0 and 100 (exclusive) and --window-days at least 7")
    if args.service and not (args.total and args.errors):
        parser.error("--service needs --total and --errors")
    if args.service and not re.fullmatch(r"[A-Za-z0-9_.-]+", args.service):
        parser.error("--service accepts letters, digits, dot, dash and underscore")

    budget = round(1 - args.slo / 100, 10)
    hours = args.window_days * 24
    tiers = [(share * hours / h, *rest) for share, *rest in TIERS for h in [rest[1]]]
    out = sys.stderr if args.service else sys.stdout
    print(f"SLO {args.slo}% over {args.window_days} days: error budget {budget:.4%}, "
          f"{budget * hours * 60:.1f} minutes of full outage", file=out)
    for rate, long, _, short, severity in tiers:
        print(f"  {severity:6} burn rate {rate:g} over {long} and {short}: error ratio > {rate * budget:.4%}", file=out)
        if rate * budget >= 1:
            print("  warning: above 100%, this alert can never fire; use fewer tiers for such a low SLO", file=out)
    if not args.service:
        return 0

    windows = sorted({w for t in tiers for w in (t[1], t[3])},
                     key=lambda w: int(w[:-1]) * {"m": 1, "h": 60, "d": 1440}[w[-1]])
    print(f"groups:\n  - name: slo-{args.service}\n    rules:")
    for w in windows:
        print(f"      - record: slo:error_ratio:rate{w}\n        labels: {{service: \"{args.service}\"}}\n"
              f"        expr: |-\n          (sum(rate({args.errors}[{w}])) or vector(0))\n"
              f"          / sum(rate({args.total}[{w}]))")
    for rate, long, _, short, severity in tiers:
        cond = [f'slo:error_ratio:rate{w}{{service="{args.service}"}} > {rate * budget:.10g}' for w in (long, short)]
        print(f"      - alert: ErrorBudgetBurn\n        expr: |-\n          {cond[0]}\n          and {cond[1]}\n"
              f"        labels: {{severity: {severity}, service: \"{args.service}\", window: {long}}}\n"
              f"        annotations:\n          summary: \"{args.service} burns its error budget {rate:g}x too fast\"\n"
              f"          runbook_url: \"https://runbooks.example.com/{args.service}\"")
    return 0


if __name__ == "__main__":
    sys.exit(main())
