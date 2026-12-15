"""Trace real Zeek loads in an empty directory and check the MMS log contract."""
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

MMS = Path(__file__).resolve().parents[1]
TRACE = MMS / "testing/Traces/report-bit-string-padding.pcap"
OBSERVER = MMS / "testing/Scripts/count-pdus.zeek"
MODES = {
    "default": [],
    "off": ["mms::log_pdu_information_report=F"],
    "summary": ["mms::log_pdu_information_report=T", "mms::log_pdu_information_report_values=F"],
    "detail": ["mms::log_pdu_information_report=T", "mms::log_pdu_information_report_values=T"],
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True)
class Layout:
    plugins: Path
    site: Path

    def targets(self):
        return {"OSS_PRES": self.plugins / "OSS_PRES", "OSS_MMS": self.plugins / "OSS_MMS",
                "mms": self.site / "packages/mms", "local.zeek": self.site / "local.zeek"}


class Zeek:
    def __init__(self, prefix):
        self.prefix = prefix.resolve(strict=True)
        self.bin = self.prefix / "bin"
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("ZEEK", "BRO", "MMS_"))}
        self.env["PATH"] = f"{self.bin}:{os.environ['PATH']}"
        self.binary = self.bin / "zeek"
        self.version = self.config("version")
        require(Path(self.config("prefix")).resolve() == self.prefix, "zeek-config prefix mismatch")
        self.system = Layout(Path(self.config("plugin_dir")), Path(self.config("site_dir")))
        self.spicy = Path(self.config("lib_dir")) / "zeek/spicy"
        for path in (self.system.plugins, self.system.site, self.system.site / "packages"):
            require(path.is_dir() and path.resolve() == path and path.is_relative_to(self.prefix),
                    f"Expected a real directory under {self.prefix}: {path}")

    def config(self, key):
        return subprocess.check_output([self.bin / "zeek-config", "--" + key],
                                       env=self.env, text=True).strip()

    def revision(self, layout):
        revisions = {(layout.plugins / name / "REVISION").read_text().strip()
                     for name in ("OSS_MMS", "OSS_PRES")}
        require(len(revisions) == 1, "MMS and PRES were built at different revisions")
        return revisions.pop()

    def environment(self, layout):
        env = self.env.copy()
        if layout != self.system:
            # Only an isolated rehearsal may override the default search paths.
            paths = self.config("zeekpath").split(":")
            paths[paths.index(str(self.system.site))] = str(layout.site)
            env.update(ZEEKPATH=":".join(paths), ZEEK_PLUGIN_PATH=str(layout.plugins))
        return env

    def check_loads(self, layout, out):
        opens = (out / "opens").read_text()
        names = re.findall(r'openat\([^,]+, "([^"]+\.(?:so|hlto))", [^)]*\)\s+= \d+', opens)
        libs = sorted(set(map(Path, names)))
        (out / "loaded-libraries.txt").write_text("".join(f"{p}\n" for p in libs))
        loaded = [Path(line.strip()) for line in (out / "loaded_scripts.log").read_text().splitlines()]
        for name in ("tpkt", "cotp", "sess"):
            expected = self.spicy / (name + ".hlto")
            require([p for p in libs if p.name == expected.name] == [expected], f"Check {expected} in {out}")
        for name in ("PRES", "MMS", "ACSE"):
            base = layout.plugins / ("OSS_" + name)
            actual = [p for p in libs if p.name.startswith(f"OSS-{name}.")]
            require(len(actual) == 1 and actual[0].parent == base / "lib", f"Unexpected {name}: {actual}")
            for script in ("scripts/__preload__.zeek", "scripts/types.zeek", "lib/bif/events.bif.zeek"):
                require(loaded.count(base / script) == 1, f"Check {base / script} in {out}")
        targets = layout.targets()
        for path in (targets["local.zeek"], targets["OSS_MMS"] / "scripts/events.zeek",
                     targets["mms"] / "__load__.zeek", targets["mms"] / "pdu_log.zeek"):
            require(loaded.count(path) == 1, f"Expected one load of {path} in {out}")
        for path in loaded:
            require(not path.is_relative_to(MMS.parents[1]), f"Loaded checkout script {path}")
            if path.name == "pdu_log.zeek":
                require(path.parent == targets["mms"], f"Unexpected MMS policy: {path}")
        paths = [targets["local.zeek"], *sorted(targets["mms"].glob("*.zeek"))]
        (out / "config.sha256").write_text("".join(f"{sha(p)}  {p}\n" for p in paths))

    def run(self, layout, out, pcap, mode, *, observe=False, port="-", revision=""):
        out.mkdir()
        args = [str(self.binary), "-C", "-r", str(pcap), "local"]
        if observe:
            observer = out / "count-pdus.zeek"
            shutil.copyfile(OBSERVER, observer)
            if port != "-":
                require(port.isdecimal() and 0 < int(port) < 65536, f"Invalid port: {port}")
                with observer.open("a") as stream:
                    print("event zeek_init() { Analyzer::register_for_port(Analyzer::ANALYZER_TPKT, "
                          + str(int(port)) + "/tcp); }", file=stream)
            args += [str(observer), "LogAscii::use_json=F"]
        if mode:
            args += ["mms::log_pdu=T", *MODES[mode]]
        (out / "input.sha256").write_text(sha(pcap) + "  -\n")
        (out / "environment.txt").write_text(
            f"Zeek {self.version}\n{revision}\ncommand={shlex.join(args)}\n")
        with (out / "engine.log").open("w") as log:
            rc = subprocess.call(["strace", "-f", "-qq", "-s", "4096", "-e", "trace=openat",
                                  "-o", "opens", *args], cwd=out, env=self.environment(layout),
                                 stdout=log, stderr=subprocess.STDOUT)
        (out / "engine.exit").write_text(f"{rc}\n")
        require(rc == 0, f"Zeek exited {rc}, see {out}/engine.log")
        for file in ("engine.log", "reporter.log"):
            path = out / file
            if path.exists():
                require(not re.search(r"expression error|Reporter::ERROR|ignoring dynamic plugin|"
                                      r"already (registered|defined)|\berror\b", path.read_text(), re.I),
                        f"Zeek diagnostic in {path}")
        self.check_loads(layout, out)

    def smoke(self, layout, root, trace=TRACE):
        root.mkdir()
        revision = self.revision(layout)
        shutil.copyfile(trace, root / "input.pcap")
        for mode in (None, "default", "detail"):
            out = root / (mode or "legacy")
            self.run(layout, out, root / "input.pcap", mode, revision=revision)
            for name in ("mms.log", "mms_varlist_access.log"):
                require(any(line and not line.startswith("#") for line in (out / name).read_text().splitlines()),
                        f"Missing legacy records in {out / name}")
            pdu = out / "mms_pdu.log"
            if not mode:
                require(not pdu.exists() or not pdu.stat().st_size, f"Unexpected default log: {pdu}")
                continue
            rows = list(map(json.loads, pdu.read_text().splitlines()))
            require([r["pdu_type"] for r in rows] == ["initiate_request", "initiate_response", "unconfirmed"]
                    and rows[-1]["service"] == "information_report" and rows[-1]["result_count"] == 4
                    and rows[-1]["iec61850_report"]["rpt_id"] == "FixtureReport"
                    and (len(rows[-1]["results"]) == 4 if mode == "detail" else "results" not in rows[-1]),
                    f"Unexpected PDU projection: {pdu}")
        print(f"Passed legacy, summary and detail smoke tests: {root}", flush=True)

    def replay(self, root, jobs):
        revision = self.revision(self.system)

        def one(item):
            directory, digest, mode, port = item
            pcap, out = directory / "input.pcap", directory / "zeek"
            require(sha(pcap) == digest, f"Input mismatch: {pcap}")
            self.run(self.system, out, pcap, mode, observe=True, port=port, revision=revision)
            require((out / "input.sha256").read_text().split()[0] == digest, f"Input changed: {pcap}")
            events = list(map(json.loads, (out / "mms-pdus.jsonl").read_text().splitlines()))
            rows = list(map(json.loads, (out / "mms_pdu.log").read_text().splitlines()))
            require(len(events) == len(rows) > 0, f"Missing PDUs in {out}")
            for event, row in zip(events, rows):
                require(all(event.get(k, "-") == row.get(k, "-") for k in ("uid", "pdu_type", "service", "invoke_id"))
                        and event["is_orig"] == (row["direction"] == "orig_to_resp"),
                        f"PDU event mismatch: {out}, event {event['seq']}")

        cases = []
        for group, schedule in (("cases", "schedule.txt"), ("extra", "more.txt")):
            for line in (root / schedule).read_text().splitlines():
                name, digest, mode, port = line.split()
                require(re.fullmatch(r"mms-[\w.-]+", name) and mode in MODES, f"Invalid schedule: {line}")
                cases.append((root / group / name, digest, mode, port))
        require(cases and len({d for d, *_ in cases}) == len(cases), "Empty or duplicate replay list")
        with ThreadPoolExecutor(jobs) as pool:
            list(pool.map(one, cases))
        print(f"Passed {len(cases)} system Zeek replays: {root}")
