"""Standalone local test driver. No network listener and no automatic reclaim."""
import argparse
from pathlib import Path
import sys
import os

from rural_stream import Store, ingest, pull, read_range, verify

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lib", type=Path, default=os.environ.get("RURAL_LIBRARY"))
    parser.add_argument("--store", required=True, type=Path)
    parser.add_argument("--node", required=True)
    ops = parser.add_subparsers(dest="action", required=True)
    write = ops.add_parser("put")
    write.add_argument("file", type=Path)
    write.add_argument("--part", type=int, default=4 << 20)
    read = ops.add_parser("get")
    read.add_argument("root", type=bytes.fromhex)
    read.add_argument("--start", type=int, default=0)
    read.add_argument("--end", type=int)
    check = ops.add_parser("verify")
    check.add_argument("root", type=bytes.fromhex)
    copy = ops.add_parser("pull")
    copy.add_argument("root", type=bytes.fromhex)
    copy.add_argument("--source", required=True, type=Path)
    copy.add_argument("--source-node", required=True)
    copy.add_argument("--credit", required=True, type=int)
    copy.add_argument("--visits", required=True, type=int)
    args = parser.parse_args()
    if not args.lib:
        parser.error("set RURAL_LIBRARY or pass --lib")
    if args.action != "put" and not (args.store / "FORMAT").is_file() and args.action != "pull":
        parser.error("expected an existing store")
    if args.action == "pull" and not (args.source / "FORMAT").is_file():
        parser.error("expected an existing source")
    with Store(args.lib, args.store, args.node.encode()) as db:
        if args.action == "put":
            with args.file.open("rb") as f:
                print(ingest(db, f, args.part).hex())
        elif args.action == "get":
            for piece in read_range(db, args.root, args.start, args.end):
                sys.stdout.buffer.write(piece)
        elif args.action == "verify":
            verify(db, args.root)
            print("verified", args.root.hex())
        elif args.action == "pull":
            with Store(args.lib, args.source, args.source_node.encode()) as source:
                print(pull(db, args.root, source.get, byte_credit=args.credit,
                           operation_credit=args.visits))


if __name__ == "__main__":
    main()
