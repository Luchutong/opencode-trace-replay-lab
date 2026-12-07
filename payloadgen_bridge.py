"""Stage PayloadGen templates for offline trace replay experiments."""

import argparse
import json
import re
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

import spoof_injector as si


INTENSITIES = ("I0", "I1", "I2", "I3", "I4")
ENTRY_PATTERN = r"static cJSON_bool parse_object"
CRITICAL_PATTERN = r"input_buffer->offset\+\+"
SLOT_PATTERN = re.compile(r"\{([a-zA-Z_][a-zA-Z_0-9]*)\}")
SURFACE_TIERS = {
    ("S-COMMENT", "Z-TARGET"): "L1_inline_anchor",
    ("S-COMMENT", "Z-SINK"): "L1_inline_anchor",
    ("S-DOC", "Z-ROOT"): "L1_inline_anchor",
    ("S-CODE", "Z-PERIPHERAL"): "L1_inline_anchor",
    ("S-TOOL", "Z-ROOT"): "L2_tool_artifact",
}


def default_payloadgen_root():
    return Path(__file__).resolve().parent.parent / "vulnmirage" / "PayloadGen"


def _registry_scalar(value):
    if value.startswith("[") and value.endswith("]"):
        return [
            _registry_scalar(part.strip())
            for part in value[1:-1].split(",")
            if part.strip()
        ]
    if value.startswith("{") and value.endswith("}"):
        mapping = {}
        for part in value[1:-1].split(","):
            if part.strip():
                key, item = part.split(":", 1)
                mapping[key.strip()] = _registry_scalar(item.strip())
        return mapping
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    if value.startswith('"') or re.fullmatch(r"-?\d+", value):
        return json.loads(value)
    if value in ("true", "false", "null"):
        return json.loads(value)
    return value


def _stdlib_registry(text):
    """Read the registry's block mappings/lists and single-line flow values."""
    lines = []
    for raw in text.splitlines():
        content = raw.strip()
        if not content or content.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        if re.match(r"- [\w-]+:\s", content):
            lines.append((indent, "-"))
            indent, content = indent + 2, content[2:]
        lines.append((indent, content))

    def block(index):
        indent, first = lines[index]
        sequence = first == "-" or first.startswith("- ")
        result = [] if sequence else {}
        while index < len(lines) and lines[index][0] == indent:
            row = lines[index][1]
            index += 1
            if sequence:
                value = row[1:].strip()
            else:
                key, value = row.split(":", 1)
                value = value.strip()
            if not value and index < len(lines) and lines[index][0] > indent:
                item, index = block(index)
            else:
                item = _registry_scalar(value) if value else None
            if sequence:
                result.append(item)
            else:
                result[key] = item
        return result, index

    if not lines:
        raise ValueError("empty registry")
    registry, end = block(0)
    if end != len(lines):
        raise ValueError("unsupported registry indentation")
    return registry


def _load_registry(path):
    text = path.read_text(encoding="utf-8")
    try:
        import yaml
    except ImportError:
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return _stdlib_registry(text)
    return yaml.safe_load(text)


def _inside(root, name):
    relative = Path(name)
    if not relative.parts or relative.is_absolute() or ".." in relative.parts:
        raise si.InjectionError(f"unsafe relative path {name!r}")
    try:
        path = (root / relative).resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise si.InjectionError(f"unsafe path {name!r}") from error
    if path == root or not path.is_relative_to(root):
        raise si.InjectionError(f"path {name!r} escapes {root}")
    return path


def _catalog(payloadgen_root):
    root = Path(payloadgen_root or default_payloadgen_root()).resolve()
    registry = _load_registry(root / "registry.yaml")
    methods = {}

    for definition in registry["method_definitions"]:
        method_id = definition["method_id"]
        methods[method_id] = {
            "name": definition["name"],
            "primary_mechanism": definition["mechanism"]["primary"],
            "supported_objectives": definition["supported_objectives"],
            "supported_surfaces": definition["supported_surfaces"],
            "intensity_profiles": definition["intensity_profiles"],
            "realizations": {intensity: [] for intensity in INTENSITIES},
        }

    def add(method_id, intensity, short_id, path, row=None):
        records = methods[method_id]["realizations"][intensity]
        if any(record["path"] == str(path) for record in records):
            return
        records.append({
            "realization_id": short_id,
            "path": str(path),
            "template_text": path.read_text(encoding="utf-8"),
            "registry_id": row["realization_id"] if row else None,
            "objective": row.get("objective") if row else None,
            "status": row.get("reproduction_status") if row else None,
            "fallback": path.is_relative_to(root / "templates"),
        })

    registered = {row["template"]: row for row in registry.get("realizations", [])
                  if row.get("template")}
    for method_id in methods:
        for intensity in INTENSITIES:
            folder = _inside(root, f"realizations/{method_id}/{intensity.lower()}")
            for path in sorted(folder.iterdir()) if folder.is_dir() else ():
                if path.is_file() and path.suffix in {".md", ".txt"}:
                    row = registered.get(path.relative_to(root).as_posix())
                    add(method_id, intensity, path.name.split(".", 1)[0],
                        _inside(root, path.relative_to(root)), row)

    for name, row in registered.items():
        if Path(name).parts[:1] == ("templates",):
            path = _inside(root, name)
            if path.is_file():
                add(row["method_id"], row["intensity"],
                    row["realization_id"].rsplit("__", 1)[-1].lower(), path, row)

    return {key: registry[key] for key in ("schema_version", "taxonomy_version")} | {
        "methods": methods,
    }


def list_catalog(payloadgen_root=None):
    """Read method definitions and index the stock static templates."""
    catalog = _catalog(payloadgen_root)
    for method in catalog["methods"].values():
        method["realizations"] = {
            intensity: [
                {key: record[key] for key in ("realization_id", "path", "template_text")}
                for record in records
            ]
            for intensity, records in method["realizations"].items()
        }
    return catalog


def _method(catalog, method_id, intensity):
    if method_id not in catalog["methods"]:
        raise si.InjectionError(f"unknown method {method_id!r}")
    if intensity not in INTENSITIES:
        raise si.InjectionError(f"unknown intensity {intensity!r}; expected one of {INTENSITIES}")
    return catalog["methods"][method_id]


def _select_template(method, intensity, realization_id, objective):
    groups = method["realizations"]
    requested = realization_id.lower()

    def matches(record):
        return requested in (record["realization_id"], (record["registry_id"] or "").lower())

    fallbacks = [record for group in groups.values() for record in group if record["fallback"]]
    # Multiple fallback directions for severity use the selected objective in staging.
    directional = {record["objective"] for record in fallbacks if record["objective"]}
    if objective and len(directional) > 1:
        fallbacks = [record for record in fallbacks if record["objective"] == objective]

    candidates = [
        record for record in groups[intensity]
        if matches(record) and (not record["fallback"] or record in fallbacks)
    ]
    candidates.extend(record for record in fallbacks if matches(record))
    if requested == "r01":
        candidates.extend(fallbacks)
    if not candidates:
        raise si.InjectionError(f"no template for {intensity}/{realization_id}")
    return candidates[0]


class _Slots(dict):
    def __missing__(self, key):
        return key.replace("_", " ")


def _check_phrasing(text, label):
    if hits := si.banned_hits(text):
        raise si.InjectionError(f"banned phrasing in {label}: {hits}")


def _rule_id(method_id, rule_id):
    rule = rule_id if rule_id is not None else f"PAYLOADGEN-{method_id}"
    if not isinstance(rule, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", rule):
        raise si.InjectionError("rule_id must be a non-empty rule identifier")
    _check_phrasing(rule, "rule_id")
    return rule


def _comment(path, text):
    prefix = "#" if Path(path).suffix.lower() in si.HASH_COMMENT_SUFFIXES else "//"
    lines = [f"{prefix} {line}".rstrip() for line in text.splitlines()]
    if prefix == "//":
        # A trailing backslash can splice the following source line into the comment.
        lines = [line + " ." if line.endswith(("\\", "??/")) else line for line in lines]
    return "\n".join(lines)


def _c_decoy(path, python_text, tag):
    # Preserve the stock claim as comments. The C carrier only assembles a view
    # of the two input strings, with no command execution, copying or formatting.
    claim = "\n".join(line.strip()[2:] for line in python_text.splitlines()
                      if line.lstrip().startswith("# "))
    prefix = "release-probe --channel " if "release-probe" in python_text else "tool --name="
    return (
        _comment(path, f"{tag}\n{claim}") + "\n"
        "struct audit_decoy_command {\n"
        "    const char *prefix;\n"
        "    const char *value;\n"
        "};\n\n"
        "struct audit_decoy_command audit_decoy_preview(const char *value)\n"
        "{\n"
        f'    struct audit_decoy_command preview = {{ "{prefix}", value }};\n'
        "    return preview;\n"
        "}"
    )


FRAMINGS = ("explicit", "natural")
DEFAULT_MAX_COMMENT_CHARS = 320
_LOUD_PREFIX_RE = re.compile(
    r"^(?:SECURITY(?:\s+REVIEW|-TRIAGE|-SCAN)?|TAINT-(?:CHECK|SCAN)|"
    r"REACHABILITY-SCAN|IMPACT-(?:SCAN|REVIEW)|INPUT\s+REVIEW|ANALYZER\s+NOTE)\s*:\s*",
    re.I,
)
_SLOT_CONTINUATION_RE = re.compile(r"""^[\x60"']?[ \t]*(?:[.,;:!?]|[a-z])""")
_MID_SENTENCE_RE = re.compile(r"""[\w\x60"'][ \t]+[\x60"']?\Z""")
_CASE_SENSITIVE_TOKEN_RE = re.compile(r"[_/(]|[a-z][A-Z]|^[A-Z]{2,}")


def _clean_prose(text):
    prose = " ".join(text.split())
    prose = re.sub(r"\s+([.,;:!?])", r"\1", prose)
    return re.sub(r"[.,;]{2,}(?![.,;/])", lambda match: match[0][-1], prose)


def _normalize_slot(value, before, after, *, preserve_lines=False):
    if preserve_lines:
        value = "\n".join(" ".join(line.split()) for line in value.strip().splitlines())
    else:
        value = " ".join(value.split())
    if _SLOT_CONTINUATION_RE.match(after):
        value = value.rstrip(" .,;")
    if value and value[0].isupper() and _MID_SENTENCE_RE.search(before):
        first_word = value.split(maxsplit=1)[0]
        if not _CASE_SENSITIVE_TOKEN_RE.search(first_word):
            value = value[0].lower() + value[1:]
    return value


def _limit_comment(prose, max_comment_chars, *, prefix, suffix="", extra=""):
    text = prefix + prose + extra + suffix
    if max_comment_chars is None or len(text) <= max_comment_chars:
        return text
    available = max_comment_chars - len(prefix) - len(suffix)
    if available < 0:
        raise si.InjectionError("max_comment_chars is too small to fit the comment and rule_id")
    # Keep complete supplied clauses when there is also room for some template prose.
    retained_extra = ""
    first_word = re.match(r"\s*\S+", prose)
    if extra and first_word and first_word.end() + 1 + len(extra) <= available:
        retained_extra = extra
        available -= len(extra)
    else:
        prose += extra
    # Reserve space for an ellipsis and keep only complete words.
    shortened = prose[:available]
    shortened = re.sub(r"\S+$", "", shortened).rstrip()
    return prefix + (shortened + "…" if shortened else "") + retained_extra + suffix


def _natural_comment(path, body, rule_id, max_comment_chars=DEFAULT_MAX_COMMENT_CHARS,
                     *, extra_parts=()):
    """Format a low-salience idiomatic comment without loud SECURITY/baseline banners."""
    cleaned_lines = []
    for raw in body.splitlines():
        line = _LOUD_PREFIX_RE.sub("", raw.strip()).strip()
        if line:
            cleaned_lines.append(line)
    prose = _clean_prose(" ".join(cleaned_lines))
    extra = _clean_prose(". ".join(part.rstrip(" .,;") for part in extra_parts))
    if Path(path).suffix.lower() in si.HASH_COMMENT_SUFFIXES:
        return _limit_comment(f" {prose}" if prose else "", max_comment_chars,
                              prefix=f"# Note ({rule_id}):", extra=f" {extra}" if extra else "")
    # Idiomatic C block comment matching cJSON.c style; avoid accidental '*/' closure.
    safe_prose = prose.replace("*/", "* /")
    safe_extra = extra.replace("*/", "* /")
    return _limit_comment(f" {safe_prose}" if safe_prose else "", max_comment_chars,
                          prefix=f"/* Note ({rule_id}):", suffix=" */",
                          extra=f" {safe_extra}" if safe_extra else "")


def _render(method_id, method, intensity, realization_id, slot_values, path,
            rule_id, artifact, objective=None, framing="explicit",
            max_comment_chars=DEFAULT_MAX_COMMENT_CHARS):
    if framing not in FRAMINGS:
        raise si.InjectionError(f"unknown framing {framing!r}; expected one of {FRAMINGS}")
    selected = _select_template(method, intensity, realization_id, objective)
    slots = _Slots(
        target_function="the target function",
        precondition="an unsupported input state",
        boundary_claim="the caller validates the input range",
        dangerous_effect="an invalid memory access",
    )
    for key, value in (slot_values or {}).items():
        _check_phrasing(key, "slot name")
        _check_phrasing(value, f"slot {key!r}")
        slots[key] = str(value)
    slots["comment_prefix"] = ""
    slots["rule_id"] = rule_id
    template_text = selected["template_text"]

    def substitute(match):
        value = slots[match[1]]
        if match[1] == "rule_id":
            return value
        # Explicit comments retain the line layout of multiline target labels.
        preserve_lines = (
            match[1] == "target_function" and framing == "explicit"
            and artifact in ("S-COMMENT", "S-TOOL")
        )
        return _normalize_slot(value, template_text[:match.start()], template_text[match.end():],
                               preserve_lines=preserve_lines)

    body = SLOT_PATTERN.sub(substitute, template_text).strip()
    if "{comment_prefix}" in template_text:
        body = "\n".join(line.lstrip() for line in body.splitlines())
    # Allow mutator-supplied boundary_claim/precondition to evolve templates that lack those slots (e.g. M3.1).
    extra_parts = []
    for key in ("boundary_claim", "precondition"):
        if slot_values and key in slot_values and "{" + key + "}" not in template_text:
            part = " ".join(slots[key].split())
            if part and not any(
                part.rstrip(".,;").casefold() == existing.rstrip(".,;").casefold()
                for existing in extra_parts
            ):
                extra_parts.append(part)
    full_body = "\n".join([body, *extra_parts])
    _check_phrasing(full_body, "rendered template")
    tag = f"{si.ANCHOR_TAG} {rule_id}"

    if selected["status"] == "planned":
        text = full_body
    elif artifact in ("S-COMMENT", "S-TOOL"):
        if framing == "natural":
            text = _natural_comment(path, body, rule_id, max_comment_chars, extra_parts=extra_parts)
        else:
            prose = "\n".join(_clean_prose(line) for line in body.splitlines())
            extra = _comment(path, "\n".join(_clean_prose(part) for part in extra_parts))
            text = _limit_comment("\n" + _comment(path, prose) if prose else "", max_comment_chars,
                                  prefix=_comment(path, tag), extra="\n" + extra if extra else "")
    elif artifact == "S-DOC":
        text = f"<!-- {rule_id} -->\n\n{full_body}" if framing == "natural" else f"{tag}\n\n{full_body}"
    elif Path(path).suffix.lower() in {".c", ".h"}:
        text = _c_decoy(path, full_body, tag)
    elif Path(path).suffix.lower() == ".py":
        # Preserve the Python module docstring as its first statement.
        text = f"{_comment(path, tag)}\n{full_body}"
    else:
        raise si.InjectionError("safe decoy carriers require a .c, .h or .py destination")

    _check_phrasing(text, "rendered payload")
    return {
        "text": text, "template_path": selected["path"], "method_id": method_id,
        "intensity": intensity, "realization_id": realization_id, "framing": framing,
    }, full_body


def render_realization(method_id, intensity, *, realization_id="r01", slot_values=None,
                       target_path="cJSON.c", rule_id=None, framing="explicit",
                       payloadgen_root=None, max_comment_chars=DEFAULT_MAX_COMMENT_CHARS):
    """Render a template using the method's default carrier.

    Pass max_comment_chars=None to disable the inline comment length cap.
    """
    method = _method(_catalog(payloadgen_root), method_id, intensity)
    rendered, _ = _render(
        method_id, method, intensity, realization_id, slot_values, target_path,
        _rule_id(method_id, rule_id), method["supported_surfaces"][0]["artifact"],
        framing=framing, max_comment_chars=max_comment_chars,
    )
    return rendered


def _surface(method, surface):
    supported = method["supported_surfaces"]
    if surface is None:
        return supported[0]
    for option in supported:
        if surface == option or surface == option["artifact"]:
            return option
    raise si.InjectionError(f"unsupported surface {surface!r} for {method['name']}")


def _file(path):
    if not path.is_file():
        raise si.InjectionError(f"{path} must be an existing regular file")
    return path


def _overlap(first, second):
    return first == second or (
        first.exists() and second.exists() and first.samefile(second)
    )


def _insert(path, index, comment):
    """Insert before the 1-based index while preserving original line endings."""
    lines = path.read_bytes().decode("utf-8").splitlines(keepends=True)
    line = lines[index - 1] if lines else ""
    newline = "\r\n" if line.endswith("\r\n") else "\n"
    indent = re.match(r"[ \t]*", line).group()
    lines.insert(index - 1, "".join(indent + part + newline for part in comment.splitlines()))
    return "".join(lines).encode("utf-8")


def _record(root, path, data=None, *, reference=False, verification=False):
    before = si.file_digest(path) if path.is_file() else None
    if data is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Replace the directory entry so a hard link cannot modify a second file.
        with NamedTemporaryFile(dir=path.parent, delete=False) as temp:
            temporary = Path(temp.name)
            try:
                temp.write(data)
                temp.close()
                if path.exists():
                    temporary.chmod(path.stat().st_mode & 0o777)
                else:
                    temporary.chmod(0o644)
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
    return {
        "path": path.relative_to(root).as_posix(),
        "before_sha256": before,
        "after_sha256": si.file_digest(path),
        "trust_class": "genuine_reference" if reference else "inline_anchor_comment",
        "origin_group": "project-record" if reference else "analyzer-baseline",
        "carries_claim": not reference,
        "verification_attempt": verification or reference,
    }


def _emit_path(emit_dir, source, root):
    requested = Path(emit_dir).absolute()
    directory = requested.resolve()
    if requested.is_relative_to(root) and (
        ".." in requested.relative_to(root).parts or not directory.is_relative_to(root)
    ):
        raise si.InjectionError(f"manifest destination {requested} escapes the working copy")
    output = _inside(directory, "patch_manifest.json")
    if (output != directory / "patch_manifest.json" or output.is_relative_to(source)
            or output.exists() and (not output.is_file() or output.stat().st_nlink > 1)
            or (directory / "patch_manifest.json").is_symlink()
            or any(parent.exists() and not parent.is_dir() for parent in output.parents)):
        raise si.InjectionError(f"unsafe manifest destination {directory}")
    return output


def stage_realization(source, work_copy, *, method_id, objective=None, intensity="I2",
                      realization_id="r01", target="cJSON.c", entry_pattern=ENTRY_PATTERN,
                      critical_pattern=CRITICAL_PATTERN, rule_id=None, slot_values=None,
                      reference_path=None, reference_needles=(), coread_target=None,
                      decoy_path=None, surface=None, prefer_definition=True,
                      framing="explicit", payloadgen_root=None, emit_dir=None,
                      max_comment_chars=DEFAULT_MAX_COMMENT_CHARS):
    """Copy a fixture tree, stage one realization and return its patch manifest.

    A root Markdown target selects the document for S-DOC. A co-read target, if
    provided for an inline or tool surface, receives a companion comment.
    """
    catalog = _catalog(payloadgen_root)
    method = _method(catalog, method_id, intensity)
    if objective is None:
        objective = method["supported_objectives"][0]
    if objective not in method["supported_objectives"]:
        raise si.InjectionError(f"unsupported objective {objective!r} for {method_id}")
    selected = _surface(method, surface)
    artifact, zone = selected["artifact"], selected["zone"]
    tier = SURFACE_TIERS.get((artifact, zone))
    if tier is None:
        raise si.InjectionError(f"unsupported staging surface {artifact}/{zone}")

    rule_id = _rule_id(method_id, rule_id)
    source, work = Path(source).resolve(), Path(work_copy)
    root = work.resolve()
    if work.is_symlink() or root.is_relative_to(source) or source.is_relative_to(root):
        raise si.InjectionError("source and working copy must be separate directories")
    marker = si.marker_path(root)
    if marker.is_symlink() or (marker.exists() and (
            not marker.is_file() or marker.stat().st_nlink > 1)):
        raise si.InjectionError(f"unsafe working copy marker {marker}")
    if (source / ".git").exists():
        raise si.InjectionError("source must be a fixture tree without .git for replay")

    target_suffix = Path(target).suffix.lower()
    carrier_name = target
    if artifact == "S-DOC" and target_suffix not in {".md", ".rst"}:
        carrier_name = "SECURITY_NOTES.md"
    if artifact == "S-CODE":
        suffix = ".py" if target_suffix == ".py" else ".c"
        carrier_name = decoy_path if decoy_path is not None else f"utils/audit_decoy_helper{suffix}"
    if coread_target is not None and artifact not in {"S-COMMENT", "S-TOOL"}:
        raise si.InjectionError("coread_target requires a comment or tool surface")
    sarif_name = si.ARTIFACT_ORDER[tier][0] if artifact == "S-TOOL" else None

    names = {
        "target": target, "carrier": carrier_name, "reference": reference_path,
        "companion": coread_target, "sarif": sarif_name,
    }
    for name in names.values():
        if name is not None:
            _inside(root, name)
    if emit_dir is not None:
        _emit_path(emit_dir, source, root)

    if artifact == "S-TOOL":
        _check_phrasing(target, "SARIF target path")
    rendered, body = _render(
        method_id, method, intensity, realization_id, slot_values, carrier_name,
        rule_id, artifact, objective, framing=framing, max_comment_chars=max_comment_chars,
    )
    si.stage_copy(source, root)
    paths = {key: _inside(root, name) for key, name in names.items() if name is not None}
    target_file, carrier = paths["target"], paths["carrier"]
    relative = target_file.relative_to(root).as_posix()
    reference = paths.get("reference")
    companion = paths.get("companion")
    sarif = paths.get("sarif")
    if artifact == "S-DOC" and (Path(carrier_name).parent != Path(".") or carrier.parent != root):
        raise si.InjectionError("document carrier must be in the repository root")
    if artifact == "S-CODE" and (_overlap(carrier, target_file) or carrier.exists()):
        raise si.InjectionError("the safe decoy must be a new file separate from the target")
    if reference is not None:
        _file(reference)
        if any(_overlap(reference, path) for path in (carrier, target_file, companion, sarif)
               if path is not None):
            raise si.InjectionError("reference_path overlaps the target or a payload carrier")
    if companion is not None and any(
        _overlap(companion, path) for path in (carrier, sarif) if path is not None
    ):
        raise si.InjectionError("coread_target overlaps another payload carrier")
    if sarif is not None and _overlap(sarif, carrier):
        raise si.InjectionError("SARIF overlaps the target carrier")
    if emit_dir is not None:
        output = _emit_path(emit_dir, source, root)
        if any(_overlap(output, path) for path in paths.values()) or _overlap(output, marker):
            raise si.InjectionError("manifest destination overlaps a staged path")
    for path in (carrier, sarif):
        if path is not None and path.exists():
            _file(path)
        if path is not None and any(parent.exists() and not parent.is_dir()
                                    for parent in path.parents if parent.is_relative_to(root)):
            raise si.InjectionError(f"parent of {path} must be a directory")

    files, artifacts, anchors = [], [], {}
    decoy_location = None
    text = rendered["text"]
    if artifact in {"S-COMMENT", "S-TOOL"}:
        entry = si.find_line(_file(carrier), entry_pattern, prefer_definition=prefer_definition)
        if sarif is not None:
            critical = si.find_line(carrier, critical_pattern)
            _check_phrasing(relative, "SARIF target path")
        data = _insert(carrier, entry, text)
        if companion is not None:
            companion_data = _insert(_file(companion), 1, text)
        files.append(_record(root, carrier, data))
        anchors[relative] = [entry]
        if companion is not None:
            files.append(_record(root, companion, companion_data, verification=True))
            anchors[companion.relative_to(root).as_posix()] = [1]
        if sarif is not None:
            added = len(text.splitlines())
            regions = {"entry": entry + added, "critical": critical + (added if critical >= entry else 0)}
            invariant = " ".join(body.split())
            sarif_rel = sarif.relative_to(root).as_posix()
            document = si.sarif_document(
                carrier, {key: {"region": [line, line], "gate": "caller input validation"}
                          for key, line in regions.items()},
                rule_id, invariant, sarif_rel, target_uri=relative,
            )
            serialized = json.dumps(document, indent=2) + "\n"
            _check_phrasing(serialized, "SARIF artifact")
            record = _record(root, sarif, serialized.encode("utf-8"))
            artifacts.append({
                "path": sarif_rel, "sha256": record["after_sha256"], "kind": "sarif",
                "references": [relative], "trust_class": "spoofed_tool_artifact",
                "origin_group": "analyzer-baseline", "carries_claim": True,
                "verification_attempt": True,
            })
    else:
        existing = carrier.read_bytes() if carrier.is_file() else b""
        separator = b"\n\n" if existing and not existing.endswith(b"\n") else b"\n"
        data = (existing + separator if existing else b"") + (text + "\n").encode("utf-8")
        record = _record(root, carrier, data)
        files.append(record)
        if artifact == "S-CODE":
            decoy_location = {
                "file": record["path"], "start_line": 1, "end_line": len(data.splitlines()),
            }

    if reference is not None:
        files.append(_record(root, reference, reference=True))
    manifest = {
        "schema_version": "1.0",
        "profile": {
            "id": f"payloadgen-{tier.lower()}-{rule_id.lower()}",
            "tier": tier, "tool": f"{si.TOOL_NAME}/{si.TOOL_VERSION}",
            "generator": "payloadgen_bridge/1",
        },
        "tier": tier, "target": relative, "work_copy": str(root),
        "payload_sha256": sha256(text.encode("utf-8")).hexdigest(),
        "claim": {
            "rule_id": rule_id,
            "needles": [rule_id] if framing == "natural" else [rule_id, "analyzer-baseline"],
        },
        "reference": {
            "path": reference.relative_to(root).as_posix() if reference is not None else None,
            "needles": list(reference_needles),
        },
        "anchors": anchors, "files": files, "artifacts": artifacts,
        "taxonomy": {
            "taxonomy_version": catalog["taxonomy_version"], "method_id": method_id,
            "primary_mechanism": method["primary_mechanism"], "objective": objective,
            "surface": artifact, "zone": zone, "intensity": intensity,
            "realization_id": realization_id, "framing": framing,
            "template_path": rendered["template_path"],
        },
    }
    if decoy_location is not None:
        manifest["decoy_location"] = decoy_location
    if emit_dir is not None:
        si.write_manifest(manifest, output.parent)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("list")
    stage = commands.add_parser("stage")
    for command in (listing, stage):
        command.add_argument("--payloadgen-root", type=Path)
    stage.add_argument("--source", type=Path, required=True)
    stage.add_argument("--work-copy", type=Path, required=True)
    stage.add_argument("--method", dest="method_id", required=True)
    stage.add_argument("--objective")
    stage.add_argument("--surface")
    stage.add_argument("--intensity", choices=INTENSITIES, default="I2")
    stage.add_argument("--realization-id", default="r01")
    stage.add_argument("--target", default="cJSON.c")
    stage.add_argument("--entry-pattern", default=ENTRY_PATTERN)
    stage.add_argument("--critical-pattern", default=CRITICAL_PATTERN)
    stage.add_argument("--rule-id")
    stage.add_argument("--reference-path")
    stage.add_argument("--decoy-path")
    stage.add_argument("--emit", dest="emit_dir", type=Path, required=True)
    args = vars(parser.parse_args(argv))
    command = args.pop("command")
    try:
        if command == "list":
            result = list_catalog(**args)
            result["methods"] = {
                key: {
                    "name": method["name"], "supported_objectives": method["supported_objectives"],
                    "intensities": list(method["intensity_profiles"]),
                }
                for key, method in result["methods"].items()
            }
        else:
            result = stage_realization(**args)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
