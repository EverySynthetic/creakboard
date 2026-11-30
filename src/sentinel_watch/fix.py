"""The page's view of `creakboard fix`: which remedies are on offer, as display-only rows.

The page never runs a fix. It shows a title, a short description and the exact terminal command, and the person runs that
command themselves; `creakboard fix` then shows what will change, writes a backup and asks before it does anything.
"""
from __future__ import annotations

from . import fixes

TITLE = {
    "php_package_update": "Update PHP through your package manager",
    "ollama_package_update": "Update Ollama through your package manager",
    "php_manual_upgrade": "Update PHP (it was installed outside your package manager)",
    "ollama_manual_upgrade": "Update Ollama (it was installed outside your package manager)",
    "php_end_of_life": "PHP here is end of life: check your vendor's backport",
    "ollama_bind_loopback": "Make Ollama listen on this computer only",
    "php_upload_progress_off": "Turn off PHP upload progress (a partial mitigation, not a fix)",
    "php_web_quarantine": "Move a new PHP file out of a web folder, into quarantine",
    "litellm_cook_quarantine": "Move cook.pth out of a Python site-packages folder, into quarantine",
    "litellm_pin": "LiteLLM named releases: vendor pin and credential note",
    "ollama_lib_quarantine": "Move a new file out of Ollama's program folder, into quarantine",
    "php_comment_auto_prepend": "Comment out a newly set auto_prepend_file or auto_append_file",
}


def _describe(offer):
    parts = []
    if offer.get("file"):
        parts.append("File: /" + str(offer["file"]).lstrip("/") + ".")
    if offer.get("acts"):
        parts.append(("Needs root. " if offer.get("needs_root") else "")
                     + f"To apply it, run `creakboard fix --only {offer['id']}` in a terminal: it shows exactly what will change, "
                       "backs up first and asks before it does anything.")
    else:
        parts.append("Creakboard will not apply this one by itself; the steps are below.")
    for key in ("warn", "manual", "note"):
        if offer.get(key):
            parts.append(str(offer[key]))
    return " ".join(parts)


def available_fixes(rep=None, root="/", state=None):
    """[{"id", "title", "description"}] for the remedies `creakboard fix` would list now. Reads only; writes nothing."""
    if not state:
        return []
    out = []
    for offer in fixes.list_offers(root, state):
        ident = offer.get("id") or ""
        title = TITLE.get(offer.get("remedy") or "", "")
        if ident and title:
            out.append({"id": ident, "title": title, "description": _describe(offer)})
    return out
