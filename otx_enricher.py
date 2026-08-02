"""
OTX-MITRE IOC Enricher
======================
Maps OTX activity-pulse IOC data (the indicators inside each pulse) against
MITRE ATT&CK Enterprise entities and writes an enriched dataset.

Attribution flow (per pulse):
* ``adversary`` tokens are normalized and matched against MITRE group
  names/aliases and software names/aliases (exact, then word-overlap fallback).
* ``name`` + ``description`` text is scanned for group/software name mentions
  (filtered through a common-word stoplist) and for ATT&CK IDs
  (``T####``/``T####.###``/``TA####``).
* Techniques/tactics that are NOT mentioned directly still receive IOCs by
  propagation: a technique inherits the IOCs of every group/software that
  ``uses`` it (per MITRE relationships), and a tactic inherits the IOCs of the
  techniques linked to it via the technique's tactic shortnames.

Rules:
* Every MITRE entity that receives at least one IOC is included.
* Entities with zero IOCs are EXCLUDED from the output.
* Each run writes a NEW versioned file (``otx_enriched_v1.json``, ``v2.json``,
  ...); previous runs are never overwritten.

Requires only the Python standard library.
"""

import json
import os
import re
import sys
import threading
import unicodedata
from datetime import datetime, timezone

try:
    import tkinter as tk
    from tkinter import ttk
    TK_OK = True
except Exception:  # pragma: no cover
    TK_OK = False

APP_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(APP_DIR, "output")

DEFAULT_CONFIG = {
    "otx_input": os.path.join(APP_DIR, "..", "otx_fetcher", "initial_output", "otx_pulses.jsonl"),
    "mitre_input": os.path.join(APP_DIR, "..", "mitre", "output", "mitre_attacks.json"),
    "output_file": "otx_enriched",
    "min_alias_len": 3,
    "min_name_len": 4,
}
CONFIG_FILE = os.path.join(APP_DIR, "enricher_config.json")

TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
TACTIC_RE = re.compile(r"\bTA\d{4}\b")
TOKEN_SPLIT = re.compile(r"[\s,;()\[\]/|+&_-]+")

# Common English words that would otherwise false-positive as entity-name
# mentions during free-text scanning.
STOPWORDS = set("""
the a an and or but if then else of to in on for with as at by from up down
is are was were be been being do does did will would can could should may might
must shall new old one two three four five first second last over under between
through during before after about against into within without across
its it's their there here this that these those which who whom whose what when
where why how all any both each few more most other some such only own same
not no nor so very can't don't won't isn't aren't wasn't weren't
attack use used using tool tools malware campaign group software windows linux
macos office network system file files data email http https web site
attrib reg cmd powershell ssh sc query shutdown whoami ipconfig netstat
""".split())


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()


def ensure_dirs():
    os.makedirs(OUTPUT_DIR, exist_ok=True)


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                cfg.update(data)
        except Exception:
            pass
    return cfg


def save_config(cfg):
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
    except Exception:
        pass


def next_output_path(base_name):
    """Next free versioned path, e.g. output/foo_v1.json. Never overwrites."""
    ensure_dirs()
    version = 1
    while True:
        candidate = os.path.join(OUTPUT_DIR, f"{base_name}_v{version}.json")
        if not os.path.exists(candidate):
            return candidate
        version += 1


# ------------------------------------------------------------------ matching


def _norm(text):
    text = unicodedata.normalize("NFKD", text or "")
    text = "".join(c for c in text if not unicodedata.combining(c))
    return text.strip().lower()


def _tokenize(text):
    return [t for t in TOKEN_SPLIT.split(_norm(text)) if t]


def _words(text):
    return set(_tokenize(text))


def _name_aliases(entity):
    out = [entity.get("name")]
    for key in ("aliases", "x_mitre_aliases"):
        vals = entity.get(key)
        if isinstance(vals, list):
            out.extend(vals)
        elif isinstance(vals, str):
            out.append(vals)
    return [a for a in out if isinstance(a, str) and a.strip()]


class MitreIndex:
    """Indexes MITRE entities for name/alias lookup and relationship use."""

    def __init__(self, mitre_data, min_alias_len=3, min_name_len=4):
        self.groups = mitre_data.get("groups") or []
        self.software = mitre_data.get("software") or []
        self.techniques = mitre_data.get("techniques") or []
        self.tactics = mitre_data.get("tactics") or []
        self.relationships = mitre_data.get("relationships") or []

        self.tech_by_id = {t["id"]: t for t in self.techniques if t.get("id")}
        self.tactic_by_id = {t["id"]: t for t in self.tactics if t.get("id")}
        self.group_by_id = {g["id"]: g for g in self.groups}
        self.software_by_id = {s["id"]: s for s in self.software}

        # name/alias -> entity
        self.name_to_group = {}
        self.name_to_software = {}
        self.group_word_sets = {}
        self.software_word_sets = {}
        for g in self.groups:
            self.group_word_sets[g["id"]] = set()
            for alias in _name_aliases(g):
                key = _norm(alias)
                if len(alias.strip()) >= min_alias_len:
                    self.name_to_group.setdefault(key, []).append(g)
                self.group_word_sets[g["id"]] |= _words(alias)
        for s in self.software:
            self.software_word_sets[s["id"]] = set()
            for alias in _name_aliases(s):
                key = _norm(alias)
                if len(alias.strip()) >= min_alias_len:
                    self.name_to_software.setdefault(key, []).append(s)
                self.software_word_sets[s["id"]] |= _words(alias)

        # free-text name index (group + software), >= min_name_len, non-stopword
        self.text_names = {}
        for g in self.groups:
            name = g.get("name")
            if name and len(name.strip()) >= min_name_len and _norm(name) not in STOPWORDS:
                self.text_names[_norm(name)] = ("group", g["id"])
        for s in self.software:
            name = s.get("name")
            if name and len(name.strip()) >= min_name_len and _norm(name) not in STOPWORDS:
                self.text_names[_norm(name)] = ("software", s["id"])

        # propagation: source (group/software) -> techniques it uses
        self.source_to_techniques = {}
        self.technique_to_tactic_names = {}
        for r in self.relationships:
            if r.get("relationship_type") != "uses":
                continue
            src_id, tgt_id = r.get("source_id"), r.get("target_id")
            src_type, tgt_type = r.get("source_type"), r.get("target_type")
            if tgt_type == "technique" and tgt_id in self.tech_by_id:
                if src_type in ("group", "software") and src_id:
                    self.source_to_techniques.setdefault((src_type, src_id), set()).add(tgt_id)
        for t in self.techniques:
            for tactic_name in t.get("tactics") or []:
                self.technique_to_tactic_names.setdefault(t["id"], set()).add(tactic_name)

    def _entity(self, kind, entity_id):
        return (self.group_by_id.get(entity_id) if kind == "group"
                else self.software_by_id.get(entity_id))

    def _lookup_name(self, key):
        groups = self.name_to_group.get(key)
        if groups:
            return "group", groups[0]
        software = self.name_to_software.get(key)
        if software:
            return "software", software[0]
        return None

    def _lookup_words(self, words):
        best, best_score, best_tie = None, 0, False
        for kind, word_sets in (("group", self.group_word_sets),
                                ("software", self.software_word_sets)):
            for entity_id, ewords in word_sets.items():
                overlap = len(ewords & words)
                if overlap > best_score:
                    best, best_score, best_tie = (kind, entity_id), overlap, False
                elif overlap and overlap == best_score:
                    best_tie = True
        if best and best_score >= 2 and not best_tie:
            return best
        return None

    def match_adversary(self, adversary):
        if not adversary or not isinstance(adversary, str):
            return []
        tokens = _tokenize(adversary)
        results = []
        for token in tokens:
            found = self._lookup_name(token)
            if found:
                kind, entity = found
                results.append((kind, entity["id"], "exact", token))
        if not results:
            words = set(tokens)
            if words:
                found = self._lookup_words(words)
                if found:
                    kind, entity_id = found
                    entity = self._entity(kind, entity_id)
                    if entity:
                        results.append((kind, entity["id"], "token_overlap", None))
        return results

    def match_text(self, text):
        lowered = _norm(text)
        results = []

        for tech_id in set(TECH_RE.findall(text or "")):
            if tech_id in self.tech_by_id:
                results.append(("technique", tech_id, "technique_id", tech_id))
        for tactic_id in set(TACTIC_RE.findall(text or "")):
            if tactic_id in self.tactic_by_id:
                results.append(("tactic", tactic_id, "tactic_id", tactic_id))

        seen = {(kind, eid) for kind, eid, *_ in results}
        for key, (kind, entity_id) in self.text_names.items():
            if key in lowered and (kind, entity_id) not in seen:
                results.append((kind, entity_id, "name", key))
                seen.add((kind, entity_id))
        return results

    def techniques_for(self, kind, entity_id):
        return self.source_to_techniques.get((kind, entity_id), set())


# ---------------------------------------------------------------- enrichment


def enrich(pulses, index):
    """Return entity IOC maps and stats. All IOCs are grouped per entity."""
    entity_iocs = {}      # (kind, id) -> {ioc_type: set(values)}
    entity_pulses = {}    # (kind, id) -> set(pulse_ids)
    matched_pulse_ids = set()

    def add_iocs(kind, entity_id, pulse):
        key = (kind, entity_id)
        bucket = entity_iocs.setdefault(key, {})
        for ind in pulse.get("indicators") or []:
            if not isinstance(ind, dict):
                continue
            itype = ind.get("type") or "unknown"
            value = ind.get("indicator")
            if value is None:
                continue
            value = str(value).strip()
            if not value:
                continue
            bucket.setdefault(itype, set()).add(value)
        entity_pulses.setdefault(key, set()).add(pulse.get("id"))

    for pulse in pulses:
        if not isinstance(pulse, dict):
            continue
        adversary = pulse.get("adversary") or ""
        text = " ".join([pulse.get("name") or "", pulse.get("description") or ""])
        direct = index.match_adversary(adversary) + index.match_text(text)
        if direct:
            matched_pulse_ids.add(pulse.get("id"))

        for kind, entity_id, detail, token in direct:
            add_iocs(kind, entity_id, pulse)
            # propagate to techniques used by this group/software
            for tech_id in index.techniques_for(kind, entity_id):
                add_iocs("technique", tech_id, pulse)
        # Direct technique/tactic ID mentions also attach IOCs.
        for kind, entity_id, detail, token in direct:
            if kind == "technique":
                for tactic_name in index.technique_to_tactic_names.get(entity_id, set()):
                    for tactic in index.tactics:
                        if tactic.get("shortname") == tactic_name:
                            add_iocs("tactic", tactic["id"], pulse)
                            break

    # propagate technique -> tactic via technique's tactic shortnames
    technique_ids = {eid for (kind, eid) in entity_iocs if kind == "technique"}
    for tech_id in technique_ids:
        for tactic_name in index.technique_to_tactic_names.get(tech_id, set()):
            for tactic in index.tactics:
                if tactic.get("shortname") == tactic_name:
                    key = ("tactic", tactic["id"])
                    entity_iocs.setdefault(key, {})
                    entity_pulses.setdefault(key, set())
                    for itype, values in entity_iocs.get(("technique", tech_id), {}).items():
                        entity_iocs[key].setdefault(itype, set()).update(values)
                    entity_pulses[key] |= entity_pulses.get(("technique", tech_id), set())
                    break

    return entity_iocs, entity_pulses, matched_pulse_ids


def build_entities(entity_iocs, entity_pulses, index):
    """Assemble per-kind entity lists from the IOC maps. Excludes empty ones."""
    by_kind = {"group": [], "software": [], "technique": [], "tactic": []}
    lookup = {
        "group": index.group_by_id,
        "software": index.software_by_id,
        "technique": index.tech_by_id,
        "tactic": index.tactic_by_id,
    }
    for (kind, entity_id), iocs in entity_iocs.items():
        entity = lookup.get(kind, {}).get(entity_id)
        if not entity:
            continue
        ioc_count = sum(len(v) for v in iocs.values())
        if ioc_count == 0:
            continue
        entry = {
            "id": entity.get("id"),
            "name": entity.get("name"),
            "aliases": _name_aliases(entity) or [],
            "ioc_count": ioc_count,
            "iocs": {k: sorted(v) for k, v in iocs.items()},
            "pulse_ids": sorted(entity_pulses.get((kind, entity_id), set())),
        }
        if kind == "technique":
            entry["is_subtechnique"] = bool(entity.get("is_subtechnique"))
        by_kind[kind].append(entry)
    return by_kind


def run_enrichment(config, on_log=None):
    def log(msg):
        if on_log:
            on_log(msg)

    otx_path = os.path.abspath(os.path.join(APP_DIR, config["otx_input"]))
    mitre_path = os.path.abspath(os.path.join(APP_DIR, config["mitre_input"]))
    if not os.path.exists(otx_path):
        raise RuntimeError(f"OTX input not found: {otx_path}")
    if not os.path.exists(mitre_path):
        raise RuntimeError(f"MITRE input not found: {mitre_path}")

    log(f"Loading MITRE data from {mitre_path}")
    with open(mitre_path, "r", encoding="utf-8") as fh:
        mitre = json.load(fh)
    index = MitreIndex(
        mitre,
        min_alias_len=int(config.get("min_alias_len", 3)),
        min_name_len=int(config.get("min_name_len", 4)),
    )
    log(f"Indexed {len(index.groups)} groups, {len(index.software)} software, "
        f"{len(index.techniques)} techniques, {len(index.tactics)} tactics")

    log(f"Loading OTX pulses from {otx_path}")
    pulses = []
    with open(otx_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                pulses.append(json.loads(line))
    log(f"Loaded {len(pulses)} pulses")

    entity_iocs, entity_pulses, matched_pulse_ids = enrich(pulses, index)
    by_kind = build_entities(entity_iocs, entity_pulses, index)

    counts = {
        "pulses": len(pulses),
        "matched_pulses": len(matched_pulse_ids),
        "unmatched_pulses": len(pulses) - len(matched_pulse_ids),
        "groups": len(by_kind["group"]),
        "software": len(by_kind["software"]),
        "techniques": len(by_kind["technique"]),
        "tactics": len(by_kind["tactic"]),
        "total_iocs": sum(
            sum(len(v) for v in iocs.values())
            for iocs in entity_iocs.values()
        ),
    }
    log(f"Matched {counts['matched_pulses']}/{len(pulses)} pulses; "
        f"{counts['groups']} groups, {counts['software']} software, "
        f"{counts['techniques']} techniques, {counts['tactics']} tactics")

    doc = {
        "generated": utc_now_iso(),
        "att_ck_version": mitre.get("att_ck_version"),
        "scope": mitre.get("scope"),
        "counts": counts,
        "groups": by_kind["group"],
        "software": by_kind["software"],
        "techniques": by_kind["technique"],
        "tactics": by_kind["tactic"],
    }
    output_path = next_output_path(config["output_file"])
    tmp = output_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, output_path)
    log(f"Wrote {output_path}")

    return {
        "output_path": output_path,
        "counts": counts,
    }


# ---------------------------------------------------------------------- GUI


class App:
    def __init__(self, root):
        self.root = root
        self.root.title("OTX-MITRE IOC Enricher")
        self.config = load_config()
        self.events = []
        self.worker = None
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.poll_events()

    def _build_ui(self):
        pad = {"padx": 6, "pady": 4}

        frm = ttk.LabelFrame(self.root, text="Inputs")
        frm.pack(fill="x", padx=8, pady=6)
        frm.columnconfigure(1, weight=1)

        ttk.Label(frm, text="OTX pulses (JSONL):").grid(row=0, column=0, sticky="w", **pad)
        self.otx_var = tk.StringVar(value=self.config.get("otx_input", ""))
        ttk.Entry(frm, textvariable=self.otx_var, width=70).grid(
            row=0, column=1, sticky="we", **pad
        )

        ttk.Label(frm, text="MITRE data (JSON):").grid(row=1, column=0, sticky="w", **pad)
        self.mitre_var = tk.StringVar(value=self.config.get("mitre_input", ""))
        ttk.Entry(frm, textvariable=self.mitre_var, width=70).grid(
            row=1, column=1, sticky="we", **pad
        )

        self.run_btn = ttk.Button(frm, text="Run Enrichment", command=self.on_run)
        self.run_btn.grid(row=2, column=1, sticky="we", **pad)

        sf = ttk.LabelFrame(self.root, text="Status")
        sf.pack(fill="x", padx=8, pady=6)
        self.stat_labels = {}
        items = [
            ("state", "State"),
            ("pulses", "Pulses"),
            ("matched", "Pulses matched"),
            ("groups", "Groups"),
            ("software", "Software"),
            ("techniques", "Techniques"),
            ("tactics", "Tactics"),
            ("iocs", "Total IOCs"),
            ("output", "Output"),
        ]
        for i, (key, label) in enumerate(items):
            row, col = divmod(i, 2)
            ttk.Label(sf, text=label + ":").grid(
                row=row, column=col * 2, sticky="w", padx=(10, 4), pady=3
            )
            var = tk.StringVar(value="-")
            ttk.Label(sf, textvariable=var, width=48).grid(
                row=row, column=col * 2 + 1, sticky="w", padx=(0, 10)
            )
            self.stat_labels[key] = var

        lf = ttk.LabelFrame(self.root, text="Log")
        lf.pack(fill="both", expand=True, padx=8, pady=6)
        self.log_txt = tk.Text(lf, height=12, state="disabled", wrap="word")
        sb = ttk.Scrollbar(lf, command=self.log_txt.yview)
        self.log_txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.log_txt.pack(fill="both", expand=True, padx=4, pady=4)

    def on_run(self):
        if self.worker is not None and self.worker.is_alive():
            return
        self.config.update({
            "otx_input": self.otx_var.get().strip(),
            "mitre_input": self.mitre_var.get().strip(),
        })
        save_config(self.config)

        self.run_btn.config(state="disabled")
        self.stat_labels["state"].set("working...")
        self._clear_log()
        self.worker = threading.Thread(target=self._worker, daemon=True)
        self.worker.start()

    def _worker(self):
        try:
            summary = run_enrichment(
                self.config,
                on_log=lambda msg: self.events.append(("log", msg)),
            )
            self.events.append(("done", summary))
        except Exception as exc:
            self.events.append(("error", str(exc)))

    def on_close(self):
        self.root.destroy()

    def poll_events(self):
        while self.events:
            kind, payload = self.events.pop(0)
            if kind == "log":
                self._log(payload)
            elif kind == "error":
                self._log("ERROR: " + payload)
                self.stat_labels["state"].set("failed")
                self.run_btn.config(state="normal")
            elif kind == "done":
                s = payload
                c = s.get("counts", {})
                self.stat_labels["state"].set("done")
                self.stat_labels["pulses"].set(f"{c.get('pulses', 0):,}")
                self.stat_labels["matched"].set(f"{c.get('matched_pulses', 0):,}")
                self.stat_labels["groups"].set(f"{c.get('groups', 0):,}")
                self.stat_labels["software"].set(f"{c.get('software', 0):,}")
                self.stat_labels["techniques"].set(f"{c.get('techniques', 0):,}")
                self.stat_labels["tactics"].set(f"{c.get('tactics', 0):,}")
                self.stat_labels["iocs"].set(f"{c.get('total_iocs', 0):,}")
                self.stat_labels["output"].set(s.get("output_path", ""))
                self.run_btn.config(state="normal")
        self.root.after(200, self.poll_events)

    def _log(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_txt.configure(state="normal")
        self.log_txt.insert("end", f"[{ts}] {msg}\n")
        self.log_txt.see("end")
        self.log_txt.configure(state="disabled")

    def _clear_log(self):
        self.log_txt.configure(state="normal")
        self.log_txt.delete("1.0", "end")
        self.log_txt.configure(state="disabled")


def main():
    if not TK_OK:
        print("tkinter is not available - install Python with Tk support.")
        sys.exit(1)
    ensure_dirs()
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    if "--run" in sys.argv:
        ensure_dirs()
        summary = run_enrichment(load_config(), on_log=print)
        print("Output:", summary["output_path"])
        print("Counts:", summary["counts"])
    else:
        main()
