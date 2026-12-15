#!/usr/bin/env python3
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "answer_proofs.pv")
OUT = os.path.join(HERE, "results")

VARIANTS = [("main", "true, true, true"), ("NO_CHECK", "false, true, true"),
            ("NO_REQ_BIND", "true, false, true"), ("NO_BODY_BIND", "true, true, false")]
QUERIES = {
    "R1_result_accepted_was_given_by_that_host_to_that_call": r"^Query event\(gatewayAcceptsResult",
    "R2_reply_accepted_was_given_by_the_gateway_to_that_request": r"^Query event\(hostAcceptsReply",
    "R3a_each_accepted_result_has_its_own_call": r"^Query inj-event\(gatewayAcceptsResult",
    "R3b_each_accepted_reply_has_its_own_request": r"^Query inj-event\(hostAcceptsReply",
    "sanity_honest_result_accepted_is_reachable": r"^Query not event\(honestResultAccepted",
    "sanity_honest_reply_accepted_is_reachable": r"^Query not event\(honestReplyAccepted",
}


def run(variant, args):
    text = open(SRC, encoding="utf-8").read()
    text = re.sub(r"process Main\([^)]*\)\s*$", f"process Main({args})\n", text.rstrip() + "\n")
    tmp = os.path.join(HERE, f".answer_proofs_{variant}.pv")
    open(tmp, "w", encoding="utf-8").write(text)
    t0 = time.time()
    try:
        out = subprocess.run(["proverif", tmp], capture_output=True, text=True, timeout=600).stdout
    finally:
        os.remove(tmp)
    secs = time.time() - t0
    summary = out.split("Verification summary:")[-1]
    res = {}
    for name, pat in QUERIES.items():
        m = re.search(pat + r".*? is (true|false|cannot be proved)\.?", summary, re.M)
        res[name] = m.group(1) if m else "no answer"
    return res, out, secs


def main():
    os.makedirs(OUT, exist_ok=True)
    rows, detail = {}, []
    for variant, args in VARIANTS:
        res, out, secs = run(variant, args)
        rows[variant] = {"flags": args, "seconds": round(secs, 2), **res}
        detail.append(f"===== {variant}  Main({args})  {secs:.1f} s\n{out.split('Verification summary:')[-1].strip()}\n")
    ver = subprocess.run(["proverif", "-help"], capture_output=True, text=True).stdout.splitlines()[:1]
    lines = [f"ProVerif results for answer_proofs.pv ({ver[0] if ver else ''})",
             "'.' the property holds, 'X' an attack was found. Sanity rows are the reverse: X means reachable (as it must be).",
             ""]
    names = list(QUERIES)
    lines.append("variant        " + "  ".join(n.split("_")[0] for n in names))
    for variant, r in rows.items():
        cells = []
        for n in names:
            v = r[n]
            if n.startswith("sanity"):
                cells.append("X" if v == "false" else "?")
            else:
                cells.append("." if v == "true" else ("X" if v == "false" else "?"))
        lines.append(f"{variant:14s} " + "    ".join(cells))
    open(os.path.join(OUT, "answer_proofs_proverif.txt"), "w", encoding="utf-8").write("\n".join(lines) + "\n\n" + "\n".join(detail))
    json.dump({"tool": ver[0] if ver else "", "variants": rows}, open(os.path.join(OUT, "answer_proofs_proverif.json"), "w"), indent=1)
    print("\n".join(lines))


if __name__ == "__main__":
    sys.exit(main())
