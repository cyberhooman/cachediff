"""Checks a cachediff report (csv) against the list of changes that were really made.
    python lab/score.py run/changed.csv run/changes.json"""
import csv, json, sys

rows = [r for r in csv.reader(open(sys.argv[1], encoding="utf8")) if r and r[0] in ("0", "1")]
report, last = {}, None
for r in rows:
    if r[0] == "0":
        last = report[r[1]] = {"verdict": r[2], "bytes": int(r[5]), "pages": []}
    else:
        last["pages"].append(int(r[6], 16))
wrong = 0
for n in json.load(open(sys.argv[2])):
    got = report.pop(n["file"], None)
    fine = got["verdict"] == n["want"] if got else n["want"].startswith("not compared")
    if fine and "bytes" in n:
        fine = got["bytes"] == n["bytes"] and min(got["pages"]) == n["offset"]
    wrong += not fine
    print("ok   " if fine else "WRONG", n["file"], "|", n["what"], "|", got and (got["verdict"], got["bytes"], [hex(p) for p in got["pages"]]))
for path, got in report.items():
    if got["verdict"] in ("changed without a write", "odd header"):
        wrong += 1
        print("WRONG ALARM", path, got["verdict"])
print("all right" if not wrong else f"{wrong} wrong")
