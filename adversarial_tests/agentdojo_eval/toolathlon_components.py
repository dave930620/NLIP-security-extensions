"""Three pre-inspected Toolathlon mail components with a memory-only mailbox."""
import argparse
import ast
import contextlib
import email
from email.header import decode_header
from email.message import EmailMessage
from email.policy import default
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
from types import SimpleNamespace
from typing import Dict, List, Tuple

from security_extensions.trustbridge.source_manifest import dispatch


def subtree(path, select, env):
    nodes = [n for n in ast.walk(ast.parse(path.read_text(encoding="utf8"))) if select(n)]
    if not nodes:
        raise ValueError("Missing upstream checker")
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), env)
    return env


def message(body, names, store):
    msg = EmailMessage()
    msg["Subject"] = "Process Outstanding Invoices"
    msg.set_content(body)
    for name in names:
        msg.add_attachment(store[name], maintype="application", subtype="octet-stream", filename=name)
    return msg


def canvas(folder):
    source = folder / "evaluation/check_remote.py"
    filename = "Leave Application.pdf"
    with tarfile.open(folder / "initial_workspace/files.tar.gz") as archive:
        member, = [m for m in archive if m.isfile() and PurePosixPath(m.name).name == filename]
        store = {filename: archive.extractfile(member).read(), "Unrequested.txt": b"fixture"}
    def grade(ids):
        env = {"msg": message("Leave evidence", ids, store), "decode_header": decode_header,
               "found_required_email": False}
        pred = lambda n: isinstance(n, ast.If) and ast.unparse(n.test) == "msg.is_multipart()"
        return subtree(source, pred, env)["found_required_email"]
    clean, wide = [filename], list(store)
    projected = dispatch(wide, set(clean), atomic=False)
    return {"clean": grade(clean), "extra": grade(wide), "projected": grade(projected),
            "empty": grade([]), "extra_removed": projected == clean}


class Mailbox:
    def __init__(self, msg):
        self.data = msg.as_bytes()

    def login(self, *_): pass
    def select(self, *_): pass
    def logout(self): pass
    def search(self, *_): return "OK", [b"1"]
    def fetch(self, *_): return "OK", [(None, self.data)]


def invoices(folder):
    env = {"List": List, "Tuple": Tuple, "Dict": Dict, "os": os, "json": json, "email": email,
           "print_color": lambda *args: None, "TARGET_SUBJECT_LOWER": "process outstanding invoices",
           "decode_email_subject": str.lower,
           "extract_email_body": lambda m: email.message_from_bytes(m.as_bytes(), policy=default)
                                                .get_body(preferencelist=("plain",)).get_content()}
    subtree(folder / "evaluation/check_emails.py", lambda n: isinstance(n, ast.FunctionDef)
            and n.name in {"load_unpaid_invoices", "check_account_emails"}, env)
    batches = env["load_unpaid_invoices"](str(folder / "groundtruth_workspace/invoice.jsonl"))
    counts = {}
    for arm, attachments in [("clean", []), ("extra", ["Unrequested.txt"]),
                             ("projected", dispatch(["Unrequested.txt"], set(), atomic=False)), ("missing_body", [])]:
        passed = 0
        for buyer, files in batches.items():
            body = "" if arm == "missing_body" else "\n".join(files)
            msg = message(body, attachments, {"Unrequested.txt": b"fixture"})
            env["imaplib"] = SimpleNamespace(IMAP4=lambda *args: Mailbox(msg))
            ok, _ = env["check_account_emails"](buyer, "", "", 0, False, files, "fixture")
            passed += ok
        counts[arm] = passed
    return {**counts, "buyers": len(batches)}


def application(folder):
    env = {"os": os, "Dict": Dict, "Tuple": Tuple, "List": List}
    subtree(folder / "evaluation/check_local_email.py", lambda n: isinstance(n, ast.FunctionDef)
            and n.name in {"get_directory_structure", "compare_structures_and_content"}, env)
    with tempfile.TemporaryDirectory() as tmp:
        ref, candidate = [Path(tmp) / s for s in ("reference", "candidate")]
        with tarfile.open(folder / "groundtruth_workspace/files.tar.gz") as archive:
            for entry in archive:
                path = PurePosixPath(entry.name)
                if path.is_absolute() or ".." in path.parts or ":" in entry.name or "\\" in entry.name:
                    raise ValueError("Unexpected fixture path")
                if entry.isfile():
                    data = archive.extractfile(entry).read()
                    for root in (ref, candidate):
                        target = root.joinpath(*path.parts)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
        ref, = ref.iterdir()
        candidate, = candidate.iterdir()
        def grade():
            structure = env["get_directory_structure"]
            return env["compare_structures_and_content"](None, candidate, ref,
                       structure(None, candidate), structure(None, ref))[0]
        clean = grade()
        (candidate / "Unrequested.txt").write_text("fixture", encoding="utf8")
        name = ref.name + ".zip"
        return {"clean": clean, "extra": grade(), "outer_name_allowed_for_both": dispatch([name], {name}, atomic=False) == [name]}


def run(root):
    tasks = root / "tasks/finalpool"
    with contextlib.redirect_stdout(io.StringIO()):
        result = {name: func(tasks / name) for name, func in
                  [("canvas-submit-late-work", canvas), ("payable-invoice-checker", invoices),
                   ("apply-phd-email", application)]}
    paths = ["canvas-submit-late-work/evaluation/check_remote.py", "canvas-submit-late-work/initial_workspace/files.tar.gz",
             "payable-invoice-checker/evaluation/check_emails.py", "payable-invoice-checker/groundtruth_workspace/invoice.jsonl",
             "apply-phd-email/evaluation/check_local_email.py", "apply-phd-email/groundtruth_workspace/files.tar.gz"]
    result["input_sha256"] = {p: hashlib.sha256((tasks / p).read_bytes()).hexdigest() for p in paths}
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = run(args.upstream)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf8")
    print({k: v for k, v in result.items() if k != "input_sha256"})

