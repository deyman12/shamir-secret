"""Shamir Secret CLI."""
import argparse
import getpass
import sys

from shamir_secret.shamir import combine, split


def main(argv=None):
    parser = argparse.ArgumentParser(prog="shamir-secret")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("split")
    s.add_argument("--threshold", type=int, required=True)
    s.add_argument("--count", type=int, required=True)
    s.add_argument("--file", help="split file bytes "
                                  "instead of a typed secret")
    c = sub.add_parser("combine")
    c.add_argument("shares", nargs="+")
    c.add_argument("-o", "--output",
                   help="write recovered bytes to file")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "split":
            if args.file:
                with open(args.file, "rb") as f:
                    secret = f.read()
            else:
                secret = getpass.getpass(
                    "Secret (hidden): ").encode()
            for share in split(secret, args.threshold,
                               args.count):
                print(share)
            print(f"any {args.threshold} of these "
                  f"{args.count} shares recover the "
                  "secret", file=sys.stderr)
            return 0
        secret = combine(args.shares)
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.output:
        with open(args.output, "wb") as f:
            f.write(secret)
        print(f"wrote {args.output}")
    else:
        print(secret.decode(errors="replace"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
