"""Read a Cowrie JSON log and turn honeypot visitors into bans on the shield.

  python tools/import_honeypot.py --log sample_data/cowrie_sample.json             (preview only)
  python tools/import_honeypot.py --log cowrie.json --db demo_shield.db --write     (save bans in the shield database)
  ... --apply-firewall                                                             (really run firewall commands; needs admin)
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shield import Shield, ShieldConfig                       # noqa: E402
from shield import firewall                                    # noqa: E402
from shield.honeypot_feed import parse_cowrie, propose_bans   # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", required=True, help="path to cowrie.json (one JSON event per line)")
    ap.add_argument("--db", default="demo_shield.db")
    ap.add_argument("--threshold", type=int, default=100, help="risk needed to propose a ban (default 100)")
    ap.add_argument("--allow", nargs="*", default=[], help="IPs/CIDRs that must never be banned (your own machines)")
    ap.add_argument("--write", action="store_true", help="store the bans in the database (otherwise preview only)")
    ap.add_argument("--apply-firewall", action="store_true", help="really run firewall commands (admin/root needed)")
    args = ap.parse_args()

    with open(args.log, encoding="utf-8", errors="replace") as fh:
        intel, stats = parse_cowrie(fh)
    cfg = ShieldConfig(db_path=args.db, allowlist=tuple(args.allow))
    print(f"Read {stats['lines']} lines: {stats['events_used']} events used, "
          f"{stats['malformed']} malformed, {stats['ignored']} ignored.\n")

    print(f"{'IP':<18}{'risk':>5}  why")
    for rec in sorted(intel.values(), key=lambda r: -r.risk()):
        print(f"{rec.ip:<18}{rec.risk():>5}  {'; '.join(rec.reasons())}")

    proposals = propose_bans(intel, args.threshold, cfg)
    print(f"\n{len(proposals)} IP(s) reach the ban threshold ({args.threshold}):")
    shield = Shield(cfg) if args.write else None
    for p in proposals:
        print(f"  BAN {p.ip}  risk={p.risk}")
        if shield:
            shield.ban(p.ip, "honeypot: " + "; ".join(p.reasons), source="honeypot",
                       minutes=cfg.honeypot_ban_minutes, actor="import_honeypot")
        try:
            for cmd in firewall.ban_commands(p.ip):
                result = firewall.apply([cmd], enabled=args.apply_firewall)[0]
                state = "RAN" if result["ran"] else "dry-run"
                print(f"      [{state}] {' '.join(cmd)}")
        except firewall.FirewallError as exc:
            print(f"      [skipped] {exc}")
    if not args.write:
        print("\nPreview only. Add --write to store these bans in the shield database.")


if __name__ == "__main__":
    main()
