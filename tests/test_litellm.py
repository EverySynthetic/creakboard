"""LiteLLM 1.82.7, 1.82.8, and 1.107.0: the named releases, cook.pth, sitecustomize.py beside them, and the image digest.

Fixtures and a fake root only. Nothing here runs pip, docker, or litellm.
Run: python3 -I tests/test_litellm.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)
"""
import contextlib, io, json, os, stat, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
import sys
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import advisories as A  # noqa: E402
from sentinel_watch import fix as FX  # noqa: E402
from sentinel_watch import fixes as F  # noqa: E402
from sentinel_watch import report as R  # noqa: E402
from sentinel_watch import scan as S  # noqa: E402
from sentinel_watch import scoring as SC  # noqa: E402
from sentinel_watch import ui_text as T  # noqa: E402

# Known incident facts. Hardcoded on purpose: a mutated advisories.json must fail these, not redefine them.
DIST_187 = "litellm-1.82.7.dist-info"
DIST_188 = "litellm-1.82.8.dist-info"
DIST = "litellm-1.107.0.dist-info"
DISTS = [DIST_187, DIST_188, DIST]
ADVISORY = "GHSA-92x9-889m-jgmw"
PIN = "litellm==1.106.2"
DIGEST = "sha256:1bbcb1443bc962e45f5aad53fe3d2c30600e0379715fb6c664cdd3ac126c339e"
HEX = DIGEST.split(":", 1)[1]
SOURCE = "https://docs.litellm.ai/blog/security-incident-oct-21-2026"
SYS = "usr/lib/python3.12/site-packages"
USER = "home/a/.local/lib/python3.12/site-packages"
DEBIAN = "usr/lib/python3/dist-packages"
LOCAL = "usr/local/lib/python3.12/site-packages"
DOTVENV = "home/a/.venv/lib/python3.11/site-packages"
VENV = "home/a/venv/lib/python3.11/site-packages"
VENVS = "home/a/.virtualenvs/work/lib/python3.10/site-packages"
PROJ = "home/a/proj/.venv/lib/python3.12/site-packages"
BANNED = ("safe", "clean", "protected", "not compromised", "secure")
BLOB = f"var/lib/docker/image/overlay2/imagedb/content/sha256/{HEX}"
PODMAN = "var/lib/containers/storage/overlay-images/images.json"


def plant(root, rel, data=b"x"):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    path.write_bytes(data)
    return path


def distinfo(root, site, name=DIST):
    rel = f"{site}/{name}"
    os.makedirs(os.path.join(root, rel))
    return rel


def rules(got):
    return [hit["rule"] for hit in got["hits"]]


def reasons(got):
    return [fact.get("reason") for fact in got["not_visible"]]


class Case(unittest.TestCase):
    def setUp(self):
        self._runner, self._euid, self._frunner = A.RUNNER, F.EUID, F.RUNNER
        A.RUNNER, F.EUID, F.RUNNER = None, 0, None

    def tearDown(self):
        A.RUNNER, F.EUID, F.RUNNER = self._runner, self._euid, self._frunner

    def tree(self):
        tmp = __import__("tempfile").TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "root")
        os.makedirs(root)
        state = os.path.join(tmp.name, "state")
        return root, state

    def collect(self, root):
        return A.collect_litellm(root)

    def offers(self, root, state):
        return [offer for offer in F.list_offers(root, state) if str(offer.get("remedy", "")).startswith("litellm")]


class TestTable(Case):
    def test_the_table_is_the_incident_row(self):
        block = A.load_table()["litellm"]
        self.assertEqual(block["exact_dist_info"], DISTS)
        self.assertEqual(block["advisory"], ADVISORY)
        self.assertEqual(block["pin"], PIN)
        self.assertEqual(block["cook"], "cook.pth")
        self.assertEqual(block["sitecustomize"], "sitecustomize.py")
        self.assertEqual(block["image_digest"], DIGEST)
        self.assertEqual(block["source"], SOURCE)

    def test_a_bad_litellm_row_is_not_visible_and_is_not_a_finding(self):
        root, _state = self.tree()
        bad = json.loads(json.dumps(A.load_table()))
        bad["litellm"]["image_digest"] = "sha256:" + "ab" * 8
        got = A.collect_litellm(root, bad)
        self.assertEqual(got["product"]["verdict"], "not_visible")
        self.assertEqual(got["product"]["reason"], "table_missing")
        self.assertEqual(got["hits"], [])
        self.assertEqual(A.litellm_findings(got), [])

    def test_a_table_without_proxy_is_not_other_version(self):
        root, _state = self.tree()
        distinfo(root, SYS, "litellm-1.102.0.dist-info")
        table = json.loads(json.dumps(A.load_table()))
        table["litellm"].pop("proxy", None)
        got = A.collect_litellm(root, table)
        self.assertNotEqual(got["product"]["verdict"], "other_version")
        self.assertEqual(got["product"]["reason"], "table_missing")

    def test_assess_stays_php_and_ollama(self):
        root, _state = self.tree()
        got = A.assess(root, {"advisory_files": []})
        self.assertEqual([prod["product"] for prod in got["products"]], ["php", "ollama", "node"])
        attached = A.attach_litellm(got, self.collect(root))
        self.assertEqual(attached["products"][-1]["product"], "litellm")


class TestRelease(Case):
    def test_the_poisoned_release_is_high_and_another_version_is_not(self):
        root, _state = self.tree()
        distinfo(root, SYS)
        distinfo(root, SYS, "litellm-1.106.2.dist-info")
        got = self.collect(root)
        self.assertEqual(rules(got), [A.RULE_RELEASE])
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_POISON))
        self.assertEqual(got["product"]["version"], "1.107.0")
        self.assertEqual(got["product"]["versions"], ["1.106.2"])
        self.assertNotIn(A.IMAGE_CLEAR_SUFFIX, got["product"]["phrase"])
        found = A.litellm_findings(got)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["fact"]["rule"], A.RULE_RELEASE)
        self.assertEqual(found[0]["status"], "current")
        self.assertEqual(found[0]["fact"]["exposure"], "not_a_service")
        self.assertTrue(found[0]["title"].startswith("LiteLLM"))
        self.assertEqual(SC.score(found[0]), 75)
        self.assertIn(SOURCE, found[0]["fact"]["source"])
        self.assertEqual(found[0]["fact"]["advisory"], ADVISORY)
        self.assertEqual(got["product"]["cves"], [ADVISORY])

    def test_the_other_named_releases_are_exact_and_not_a_range(self):
        root, _state = self.tree()
        distinfo(root, SYS, DIST_187)
        distinfo(root, SYS, "litellm-1.82.6.dist-info")
        distinfo(root, SYS, "litellm-1.82.70.dist-info")
        got = self.collect(root)
        self.assertEqual(rules(got), [A.RULE_RELEASE])
        self.assertEqual(got["product"]["phrase"], A.PHRASE_LITELLM_POISON_187)
        self.assertEqual(got["product"]["version"], "1.82.7")
        self.assertEqual(got["product"]["versions"], ["1.82.6", "1.82.70"])
        self.assertEqual(got["hits"][0]["phrase"], A.PHRASE_LITELLM_POISON_187)
        self.assertEqual(SC.score(A.litellm_findings(got)[0]), 75)
        root2, _state2 = self.tree()
        distinfo(root2, SYS, DIST_188)
        plant(root2, f"{SYS}/sitecustomize.py", b"print(1)\n")
        got2 = self.collect(root2)
        self.assertEqual(rules(got2), [A.RULE_RELEASE, A.RULE_SITE])
        self.assertEqual(got2["product"]["phrase"], A.PHRASE_LITELLM_POISON_188)
        self.assertEqual(got2["product"]["version"], "1.82.8")
        self.assertIn(ADVISORY, A.litellm_note(got2["spec"]))
        self.assertEqual([offer["id"] for offer in self.offers(root2, self.tree()[1])], ["litellm_pin"])

    def test_two_named_releases_are_both_findings(self):
        root, _state = self.tree()
        distinfo(root, SYS, DIST_187)
        distinfo(root, USER, DIST)
        got = self.collect(root)
        self.assertEqual(rules(got), [A.RULE_RELEASE, A.RULE_RELEASE])
        self.assertEqual(got["product"]["phrase"], A.PHRASE_LITELLM_SEVERAL)
        self.assertEqual(got["product"]["version"], "1.82.7, 1.107.0")
        self.assertEqual([hit["phrase"] for hit in got["hits"]],
                         [A.PHRASE_LITELLM_POISON_187, A.PHRASE_LITELLM_POISON])

    def test_other_litellm_versions_are_present_and_not_this_incident(self):
        root, _state = self.tree()
        distinfo(root, SYS, "litellm-1.106.2.dist-info")
        distinfo(root, SYS, "litellm-1.107.0rc1.dist-info")
        got = self.collect(root)
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_OTHER))
        self.assertNotIn(A.IMAGE_CLEAR_SUFFIX, got["product"]["phrase"])     # no container store: none was read
        os.makedirs(os.path.join(root, "var", "lib", "docker"))
        got = self.collect(root)
        self.assertIn(A.IMAGE_CLEAR_SUFFIX, got["product"]["phrase"])        # a store that was read is named
        self.assertEqual(got["hits"], [])
        self.assertEqual(A.litellm_findings(got), [])
        self.assertEqual(got["product"]["versions"], ["1.106.2", "1.107.0rc1"])
        self.assertEqual(self.offers(root, self.tree()[1]), [])

    def test_proxy_range_is_a_finding_and_the_pin_is_not(self):
        root, _state = self.tree()
        path = distinfo(root, SYS, "litellm-1.102.0.dist-info")
        distinfo(root, SYS, "litellm-1.106.2.dist-info")
        got = self.collect(root)
        self.assertEqual(got["product"]["phrase"], A.PHRASE_LITELLM_PROXY)
        self.assertEqual(got["product"]["verdict"], "vulnerable")
        self.assertEqual(got["product"]["versions"], ["1.102.0", "1.106.2"])
        self.assertEqual(rules(got), [A.RULE_PROXY])
        found = A.litellm_findings(got)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["fact"]["rule"], A.RULE_PROXY)
        self.assertEqual(found[0]["fact"]["advisory"], "GHSA-7hp6-4w63-5g45")
        self.assertEqual(SC.score(found[0]), 75)
        self.assertIn(path, found[0]["title"])
        self.assertNotIn("1.106.2", found[0]["title"])

    def test_proxy_boundaries_match_the_ghsa_box(self):
        cases = {
            "1.91.0": True, "1.100.3": True, "1.100.4": False, "1.100.5": False,
            "1.101.0": True, "1.101.2": True, "1.101.3": False,
            "1.102.0": True, "1.102.1": True, "1.102.2": False,
            "1.103.0": True, "1.103.1": False,
            "1.104.0rc1": True, "1.104.0rc2": False, "1.104.0": False,
            "1.101.0rc1": True, "1.102.0rc1": True, "1.103.0rc1": True,
            "1.100.3.post1": True, "1.104.0-rc.1": True,
            "1.90.9": False, "1.87.0": False, "1.106.2": False, "1.107.0rc1": False,
        }
        for ver, hit in cases.items():
            self.assertEqual(bool(A._proxy_match(ver, A._proxy_spec(A.load_table()["litellm"]))), hit, ver)

    def test_proxy_does_not_outrank_the_poisoned_release(self):
        root, _state = self.tree()
        distinfo(root, SYS, DIST)
        distinfo(root, SYS, "litellm-1.102.0.dist-info")
        got = self.collect(root)
        self.assertEqual(got["product"]["phrase"], A.PHRASE_LITELLM_POISON)
        self.assertEqual(got["product"]["verdict"], "incident")
        self.assertEqual(set(rules(got)), {A.RULE_RELEASE, A.RULE_PROXY})

    def test_a_file_named_like_the_dist_info_and_a_cook_directory_are_not_hits(self):
        root, _state = self.tree()
        plant(root, f"{SYS}/{DIST}", b"not a directory")
        os.makedirs(os.path.join(root, SYS, "cook.pth"))
        plant(root, f"{SYS}/pkg/cook.pth", b"nested")
        plant(root, "etc/cook.pth", b"elsewhere")
        got = self.collect(root)
        self.assertEqual(got["hits"], [])
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_ABSENT))

    def test_a_symlink_dist_info_is_the_release_and_is_not_followed(self):
        root, _state = self.tree()
        os.makedirs(os.path.join(root, SYS))
        os.symlink("missing-target", os.path.join(root, SYS, DIST))
        got = self.collect(root)
        self.assertEqual(rules(got), [A.RULE_RELEASE])
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_POISON))


class TestCookAndSitecustomize(Case):
    def test_cook_pth_anywhere_in_a_searched_site_is_high(self):
        root, _state = self.tree()
        plant(root, f"{SYS}/cook.pth", b"COOK")
        got = self.collect(root)
        self.assertEqual(rules(got), [A.RULE_COOK])
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_COOK))
        found = A.litellm_findings(got)
        self.assertEqual(SC.score(found[0]), 75)
        self.assertEqual(found[0]["fact"]["rule"], A.RULE_COOK)

    def test_sitecustomize_alone_is_not_a_finding(self):
        root, _state = self.tree()
        plant(root, f"{SYS}/sitecustomize.py", b"print(1)\n")
        got = self.collect(root)
        self.assertEqual(got["hits"], [])
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_ABSENT))
        self.assertEqual(self.offers(root, self.tree()[1]), [])

    def test_sitecustomize_beside_cook_or_the_release_is_its_own_finding(self):
        root, _state = self.tree()
        plant(root, f"{SYS}/cook.pth", b"COOK")
        plant(root, f"{SYS}/sitecustomize.py", b"print(1)\n")
        got = self.collect(root)
        self.assertEqual(rules(got), [A.RULE_COOK, A.RULE_SITE])
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_COOK))
        root2, _state2 = self.tree()
        distinfo(root2, SYS)
        plant(root2, f"{SYS}/sitecustomize.py", b"print(1)\n")
        got2 = self.collect(root2)
        self.assertEqual(rules(got2), [A.RULE_RELEASE, A.RULE_SITE])
        self.assertTrue(got2["product"]["phrase"].startswith(A.PHRASE_LITELLM_POISON))

    def test_poison_ranks_above_cook_sitecustomize_and_the_image(self):
        root, _state = self.tree()
        distinfo(root, SYS)
        plant(root, f"{SYS}/cook.pth", b"COOK")
        plant(root, f"{SYS}/sitecustomize.py", b"print(1)\n")
        plant(root, BLOB, b"not read")
        got = self.collect(root)
        self.assertEqual(set(rules(got)), {A.RULE_RELEASE, A.RULE_COOK, A.RULE_SITE, A.RULE_IMAGE})
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_POISON))
        for found in A.litellm_findings(got):
            self.assertEqual(SC.score(found), 75, found["fact"]["rule"])

    def test_an_image_ranks_above_a_different_installed_version(self):
        root, _state = self.tree()
        distinfo(root, SYS, "litellm-1.106.2.dist-info")
        plant(root, BLOB, b"tag latest")
        got = self.collect(root)
        self.assertEqual(rules(got), [A.RULE_IMAGE])
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_IMAGE))
        self.assertNotIn(A.IMAGE_CLEAR_SUFFIX, got["product"]["phrase"])
        self.assertEqual(SC.score(A.litellm_findings(got)[0]), 75)


class TestImages(Case):
    def test_the_full_digest_in_the_overlay2_blob_or_podman_list_is_a_hit(self):
        root, _state = self.tree()
        plant(root, BLOB, b"latest")
        got = self.collect(root)
        self.assertEqual(rules(got), [A.RULE_IMAGE])
        self.assertTrue(got["hits"][0]["path"].endswith(HEX))

        root2, _state2 = self.tree()
        plant(root2, PODMAN, '{"names":["ghcr.io/example/litellm:v1.107.0"],"digest":"%s"}' % DIGEST)
        self.assertEqual(rules(self.collect(root2)), [A.RULE_IMAGE])

        root3, _state3 = self.tree()
        plant(root3, f"home/a/.local/share/docker/image/overlay2/imagedb/content/sha256/{HEX}", b"x")
        self.assertEqual(rules(self.collect(root3)), [A.RULE_IMAGE])

        root4, _state4 = self.tree()
        plant(root4, PODMAN, DIGEST.upper())
        self.assertEqual(rules(self.collect(root4)), [A.RULE_IMAGE])

    def test_a_short_prefix_or_a_tag_name_is_not_the_digest(self):
        root, _state = self.tree()
        plant(root, PODMAN, HEX[:12])
        self.assertEqual(self.collect(root)["hits"], [])
        root2, _state2 = self.tree()
        plant(root2, PODMAN, HEX[:-1])
        self.assertEqual(self.collect(root2)["hits"], [])
        root3, _state3 = self.tree()
        plant(root3, PODMAN, '{"RepoTags":["ghcr.io/berriai/litellm:latest","docker.io/litellm:main-stable"]}')
        got = self.collect(root3)
        self.assertEqual(got["hits"], [])
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_ABSENT))

    def test_an_unreadable_docker_store_is_not_visible_and_is_not_a_miss(self):
        root, _state = self.tree()
        docker = os.path.join(root, "var/lib/docker")
        os.makedirs(docker)
        os.chmod(docker, 0)
        self.addCleanup(os.chmod, docker, 0o755)
        got = self.collect(root)
        self.assertTrue(any(fact.get("reason") == "image_metadata_unreadable" and HEX in (fact.get("source") or "")
                           for fact in got["not_visible"]))
        self.assertNotIn(A.IMAGE_CLEAR_SUFFIX, got["product"]["phrase"])
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_ABSENT))
        self.assertEqual(got["hits"], [])

    def test_a_podman_list_over_the_cap_is_not_visible_and_is_not_read_in_part(self):
        root, _state = self.tree()
        old = A.IMAGE_BYTES
        A.IMAGE_BYTES = 32
        self.addCleanup(setattr, A, "IMAGE_BYTES", old)
        plant(root, PODMAN, b"x" * 64 + HEX.encode())
        got = self.collect(root)
        self.assertIn("image_metadata_too_large", reasons(got))
        self.assertEqual(got["hits"], [])
        self.assertNotIn(A.IMAGE_CLEAR_SUFFIX, got["product"]["phrase"])

    def test_a_symlink_blob_is_not_a_hit(self):
        root, _state = self.tree()
        parent = os.path.join(root, os.path.dirname(BLOB))
        os.makedirs(parent)
        os.symlink("somewhere", os.path.join(root, BLOB))
        got = self.collect(root)
        self.assertEqual(got["hits"], [])
        self.assertTrue(any(fact.get("reason") == "symlink" for fact in got["not_visible"]))


class TestPaths(Case):
    def test_user_site_debian_dist_packages_and_cheap_venvs_are_searched(self):
        root, _state = self.tree()
        for rel in (USER, DEBIAN, LOCAL, DOTVENV, VENV, VENVS):
            plant(root, f"{rel}/cook.pth", b"COOK")
        plant(root, f"{PROJ}/cook.pth", b"SKIP")
        got = self.collect(root)
        paths = [hit["path"] for hit in got["hits"]]
        for rel in (USER, DEBIAN, LOCAL, DOTVENV, VENV, VENVS):
            self.assertIn(f"{rel}/cook.pth", paths, rel)
        self.assertFalse(any("/proj/" in path for path in paths))
        self.assertEqual(len(paths), 6)

    def test_a_symlink_site_packages_is_not_followed(self):
        root, _state = self.tree()
        os.makedirs(os.path.join(root, "usr/lib/python3.12/real-packages"))
        plant(root, "usr/lib/python3.12/real-packages/cook.pth", b"COOK")
        os.symlink("real-packages", os.path.join(root, SYS))
        got = self.collect(root)
        self.assertEqual(got["hits"], [])
        self.assertIn("symlink", reasons(got))

    def test_a_symlink_python_directory_is_not_followed(self):
        root, _state = self.tree()
        os.makedirs(os.path.join(root, "usr/lib/other/site-packages"))
        plant(root, "usr/lib/other/site-packages/cook.pth", b"COOK")
        os.symlink("other", os.path.join(root, "usr/lib/python3.12"))
        got = self.collect(root)
        self.assertEqual(got["hits"], [])
        self.assertIn("symlink", reasons(got))

    def test_the_directory_cap_is_said_and_cook_pth_is_still_seen(self):
        root, _state = self.tree()
        old = A.LITELLM_DIR_CAP
        A.LITELLM_DIR_CAP = 1
        self.addCleanup(setattr, A, "LITELLM_DIR_CAP", old)
        plant(root, f"{SYS}/aaaa", b"a")
        plant(root, f"{SYS}/cook.pth", b"COOK")
        got = self.collect(root)
        self.assertIn(f"{SYS}/cook.pth", [hit["path"] for hit in got["hits"]])
        self.assertIn("item_cap", reasons(got))

    def test_an_unreadable_site_parent_is_not_visible_when_nothing_else_could_be_listed(self):
        root, _state = self.tree()
        lib = os.path.join(root, "usr/lib")
        os.makedirs(lib)
        os.chmod(lib, 0)
        self.addCleanup(os.chmod, lib, 0o755)
        got = self.collect(root)
        self.assertEqual(got["product"]["verdict"], "not_visible")
        self.assertEqual(got["product"]["reason"], "site_packages_unreadable")
        self.assertEqual(got["hits"], [])
        self.assertEqual(A.litellm_findings(got), [])

    def test_one_unreadable_site_does_not_hide_a_site_that_was_read(self):
        root, _state = self.tree()
        os.makedirs(os.path.join(root, "usr/lib/python3.12/real-packages"))
        os.symlink("real-packages", os.path.join(root, SYS))
        os.makedirs(os.path.join(root, DEBIAN))
        got = self.collect(root)
        self.assertEqual(got["product"]["verdict"], "absent")
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_ABSENT))
        self.assertIn("symlink", reasons(got))

    def test_symlink_home_is_not_absent(self):
        root, _state = self.tree()
        os.makedirs(os.path.join(root, SYS))
        os.makedirs(os.path.join(root, "home"))
        os.symlink("/tmp", os.path.join(root, "home", "bob"))
        plant(root, "etc/passwd", "bob:x:1000:1000::/home/bob:/bin/sh\n")
        got = self.collect(root)
        self.assertNotEqual(got["product"]["verdict"], "absent")
        self.assertEqual(got["product"]["verdict"], "not_visible")

    def test_an_empty_tree_says_there_was_nothing_to_look_in(self):
        """11-02 (a real Windows first run): with no site-packages and no container store at all, the line must not claim
        that site-packages or image metadata 'did not contain' anything. It says there was nothing to check."""
        root, _state = self.tree()
        got = self.collect(root)
        self.assertEqual(got["product"]["verdict"], "absent")
        self.assertEqual(got["product"]["phrase"], A.PHRASE_LITELLM_NONE)
        self.assertNotIn(A.IMAGE_CLEAR_SUFFIX, got["product"]["phrase"])
        shown = R._advisories(A.section(A.attach_litellm(
            {"products": [], "mitigation": {"status": "not_visible", "reason": "no_ini_read", "note": ""}}, got), "compared"))
        self.assertEqual(shown["products"][-1]["phrase"], A.PHRASE_LITELLM_NONE)

    def test_a_tree_with_places_to_look_says_what_was_looked_at(self):
        root, _state = self.tree()
        os.makedirs(os.path.join(root, SYS))
        os.makedirs(os.path.join(root, "var", "lib", "docker"))
        got = self.collect(root)
        self.assertEqual(got["hits"], [])
        self.assertEqual(got["not_visible"], [])
        self.assertEqual(got["product"]["verdict"], "absent")
        self.assertTrue(got["product"]["phrase"].startswith(A.PHRASE_LITELLM_ABSENT))
        self.assertIn(A.IMAGE_CLEAR_SUFFIX, got["product"]["phrase"])
        self.assertNotIn(A.PHRASE_LITELLM_POISON, got["product"]["phrase"])
        for word in BANNED:
            self.assertNotIn(word, got["product"]["phrase"])
        shown = R._advisories(A.section(A.attach_litellm(
            {"products": [], "mitigation": {"status": "not_visible", "reason": "no_ini_read", "note": ""}}, got), "compared"))
        self.assertTrue(shown["products"][-1]["phrase"].startswith(A.PHRASE_LITELLM_ABSENT))
        self.assertEqual(shown["products"][-1]["exposure"], "not_a_service")

    def test_collect_does_not_run_a_command(self):
        root, _state = self.tree()
        with unittest.mock.patch("sentinel_watch.advisories.subprocess.run") as run:
            self.collect(root)
        run.assert_not_called()


class TestReportAndPage(Case):
    def test_every_litellm_phrase_reaches_the_report(self):
        for prefix in A.PHRASE_LITELLM_NAMED + (A.PHRASE_LITELLM_SEVERAL, A.PHRASE_LITELLM_OTHER,
                                                A.PHRASE_LITELLM_ABSENT, A.PHRASE_LITELLM_COOK,
                                                A.PHRASE_LITELLM_SITE, A.PHRASE_LITELLM_IMAGE,
                                                A.PHRASE_LITELLM_PROXY):
            self.assertIn(prefix, R.ADV_PHRASES, prefix)
            shown = R._advisories({"status": "compared", "products": [
                {"product": "litellm", "verdict": "incident", "phrase": prefix, "exposure": "not_a_service",
                 "version": "", "reason": "", "cves": []}], "mitigation": {}})
            self.assertTrue(shown["products"][0]["phrase"].startswith(prefix), prefix)
            self.assertEqual(shown["products"][0]["exposure"], "not_a_service")

    def test_not_a_service_is_not_described_as_a_failed_listener_check(self):
        root, _state = self.tree()
        plant(root, f"{USER}/cook.pth", b"COOK")
        got = self.collect(root)
        sec = A.section(A.attach_litellm(
            {"products": [], "mitigation": {"status": "not_visible", "reason": "no_ini_read", "note": ""}}, got), "compared")
        self.assertEqual(sec["products"][-1]["exposure"], "not_a_service")
        text = "\n".join(R._advisories_text(R._advisories(sec)))
        self.assertIn(A.PHRASE_LITELLM_COOK, text)
        self.assertIn("not checked as a network service", text)
        self.assertNotIn("exposure: not_a_service", text)
        for word in BANNED:
            self.assertNotIn(word, text.lower())

    def test_the_page_says_a_sentence_for_each_new_reason(self):
        from sentinel_watch import ui
        expect = {"site_packages_unreadable": "could not be read",
                  "image_metadata_unreadable": "could not be read",
                  "image_metadata_too_large": "too large to read"}
        for reason, needle in expect.items():
            view = ui._advisories_view({"products": [{"product": "litellm", "verdict": "not_visible",
                                                       "phrase": reason, "reason": reason}]})
            text = view["products"][0]["text"]
            self.assertIn(needle, text, reason)
            self.assertNotIn("_", text, reason)
            self.assertTrue(text.endswith("."), text)

    def test_the_page_names_litellm_and_the_pin(self):
        found = {"kind": "advisory", "title": "LiteLLM: cook.pth found in site-packages: home/a/cook.pth"}
        self.assertEqual(T.family(found), "litellm")
        self.assertIn("poisoned", T.meaning(found))
        self.assertIn(PIN, T.advice(found))
        self.assertIn("your decision", T.advice(found))
        for word in BANNED:
            self.assertNotIn(word, T.meaning(found).lower())
            self.assertNotIn(word, T.advice(found).lower())

    def test_the_readme_scores_the_four_rules_high(self):
        import re
        readme = Path(SRC, "README.md").read_text()
        section = re.search(r"^## Checks for the October 2026 PHP and Ollama advisories.*?(?=^## )", readme, re.M | re.S)
        self.assertIsNotNone(section)
        text = section.group(0)
        for rid in (A.RULE_RELEASE, A.RULE_COOK, A.RULE_SITE, A.RULE_IMAGE, A.RULE_PROXY):
            self.assertIn(f"| `{rid}` | high | 75 |", text, rid)
        self.assertIn("Project folders, conda, pyenv, pipx and uv are not walked.", text)
        self.assertIn("Docker is not run", text)
        self.assertIn(DIGEST, text)


class TestFixes(Case):
    def test_cook_is_quarantined_without_a_baseline_and_undo_puts_it_back(self):
        root, state = self.tree()
        path = plant(root, f"{USER}/cook.pth", b"COOKBYTES")
        os.chmod(path, 0o640)
        F.EUID = 1000
        rows = self.offers(root, state)
        self.assertEqual([offer["remedy"] for offer in rows], ["litellm_cook_quarantine"])
        offer = rows[0]
        self.assertTrue(offer["acts"])
        self.assertFalse(offer["needs_root"])
        self.assertEqual(offer["commands"], [])
        self.assertIn("Vendor pin: " + PIN, offer["note"])
        self.assertIn("does not run pip", offer["note"])
        self.assertNotIn("pip install", offer["note"])
        self.assertIn("Rotate credentials", offer["note"])
        self.assertIn(SOURCE, offer["note"])
        self.assertIn(".pth", offer["warn"])
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            code = F.cli(root, state, only=offer["id"], yes=True)
        text = buf.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn(F.PASSES, text)
        self.assertIn(PIN, text)
        self.assertIn("does not run pip", text)
        self.assertNotIn("pip install", text)
        self.assertFalse(path.exists())
        for word in BANNED:
            self.assertNotIn(word, text.lower())
            self.assertNotIn(word, err.getvalue().lower())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(F.cli(root, state, undo_id=offer["id"]), 0)
        self.assertEqual(path.read_bytes(), b"COOKBYTES")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
        shown = FX.available_fixes(root=root, state=state)
        self.assertTrue(any(row["title"].startswith("Move cook.pth") for row in shown))

    def test_moving_cook_never_reads_as_a_pass_while_the_poisoned_release_is_installed(self):
        root, state = self.tree()
        path = plant(root, f"{USER}/cook.pth", b"COOKBYTES")
        (Path(root) / USER / "litellm-1.107.0.dist-info").mkdir(parents=True, exist_ok=True)
        F.EUID = 1000
        offer = [o for o in self.offers(root, state) if o["remedy"] == "litellm_cook_quarantine"][0]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            code = F.cli(root, state, only=offer["id"], yes=True)
        text = buf.getvalue()
        self.assertFalse(path.exists())                                # it was moved
        self.assertIn(F.STILL, text)
        self.assertNotIn(F.PASSES, text)
        self.assertIn("poisoned_release_still_installed", text)
        self.assertEqual(code, 4)

    def test_a_system_cook_needs_root_and_is_left_in_place_otherwise(self):
        root, state = self.tree()
        path = plant(root, f"{DEBIAN}/cook.pth", b"COOK")
        F.EUID = 1000
        offer = self.offers(root, state)[0]
        self.assertTrue(offer["needs_root"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = F.cli(root, state, only=offer["id"], yes=True)
        self.assertEqual(code, 1)
        self.assertIn("needs root", buf.getvalue())
        self.assertEqual(path.read_bytes(), b"COOK")

    def test_a_file_that_is_not_cook_pth_is_refused(self):
        root, state = self.tree()
        rel = f"{USER}/other.pth"
        path = plant(root, rel, b"NO")
        offer = {"id": F._file_id("litellm_cook_quarantine", rel), "remedy": "litellm_cook_quarantine",
                 "acts": True, "needs_root": False, "actions": [], "file": rel, "note": ""}
        result = F.apply_offer(root, state, offer)
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "refused_path")
        self.assertEqual(path.read_bytes(), b"NO")

    def test_cook_pth_outside_a_searched_site_is_not_moved(self):
        root, state = self.tree()
        path = plant(root, "etc/cook.pth", b"NO")
        offer = {"id": F._file_id("litellm_cook_quarantine", "etc/cook.pth"), "remedy": "litellm_cook_quarantine",
                 "acts": True, "needs_root": False, "actions": [], "file": "etc/cook.pth", "note": ""}
        result = F.apply_offer(root, state, offer)
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "outside_prefix")
        self.assertEqual(path.read_bytes(), b"NO")

    def test_a_symlink_cook_is_not_quarantined(self):
        root, state = self.tree()
        os.makedirs(os.path.join(root, USER))
        link = Path(root, USER, "cook.pth")
        link.symlink_to("elsewhere")
        offer = self.offers(root, state)[0]
        self.assertFalse(offer["acts"])
        self.assertIn("symlink", offer["manual"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(F.cli(root, state, only=offer["id"], yes=True), 0)
        self.assertTrue(link.is_symlink())

    def test_an_oversize_cook_is_left_in_place(self):
        root, state = self.tree()
        path = plant(root, f"{USER}/cook.pth", b"")
        os.truncate(path, F.QUARANTINE_MAX + 1)
        offer = self.offers(root, state)[0]
        self.assertFalse(offer["acts"])
        self.assertIn("left in place", offer["manual"])
        self.assertTrue(path.exists())

    def test_the_pin_is_printed_and_does_not_act_when_there_is_no_cook(self):
        root, state = self.tree()
        distinfo(root, USER)
        plant(root, f"{USER}/sitecustomize.py", b"print(1)\n")
        rows = self.offers(root, state)
        self.assertEqual([offer["id"] for offer in rows], ["litellm_pin"])
        offer = rows[0]
        self.assertFalse(offer["acts"])
        self.assertEqual(offer["commands"], [])
        self.assertEqual(offer["file"], "")
        self.assertIn("does not remove the package", offer["backup"])
        self.assertIn("Vendor pin: " + PIN, offer["note"])
        self.assertNotIn("pip install", offer["note"])
        self.assertFalse(any(str(offer.get("file", "")).endswith("sitecustomize.py") for offer in rows))
        forced = dict(offer)
        forced["acts"] = True
        result = F.apply_offer(root, state, forced)
        self.assertFalse(result["applied"])
        self.assertEqual(result["reason"], "does_not_act")
        self.assertTrue(os.path.isdir(os.path.join(root, USER, DIST)))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(F.cli(root, state, only="litellm_pin", yes=True), 0)
        text = buf.getvalue()
        self.assertIn(PIN, text)
        self.assertIn("Rotate credentials", text)
        self.assertIn("does not run pip", text)
        self.assertNotIn("pip install", text)
        for word in BANNED:
            self.assertNotIn(word, text.lower())
        shown = FX.available_fixes(root=root, state=state)
        self.assertTrue(any("vendor pin" in row["title"] for row in shown))

    def test_an_image_without_cook_prints_the_pin_and_another_version_offers_nothing(self):
        root, state = self.tree()
        plant(root, BLOB, b"x")
        self.assertEqual([offer["id"] for offer in self.offers(root, state)], ["litellm_pin"])
        root2, state2 = self.tree()
        distinfo(root2, SYS, "litellm-1.106.2.dist-info")
        self.assertEqual(self.offers(root2, state2), [])

    def test_cook_and_the_release_together_quarantine_cook_only(self):
        root, state = self.tree()
        distinfo(root, USER)
        path = plant(root, f"{USER}/cook.pth", b"COOK")
        plant(root, f"{USER}/sitecustomize.py", b"print(1)\n")
        rows = self.offers(root, state)
        self.assertEqual([offer["remedy"] for offer in rows], ["litellm_cook_quarantine"])
        self.assertFalse(any("pip" in " ".join(cmd) or "docker" in " ".join(cmd) for offer in rows for cmd in offer["commands"]))
        with contextlib.redirect_stdout(io.StringIO()):
            # 4: cook.pth moved, but the poisoned release is still installed, so this is never a pass (Claude, 0.5.2)
            self.assertEqual(F.cli(root, state, only=rows[0]["id"], yes=True), 4)
        self.assertFalse(path.exists())
        self.assertTrue(os.path.isdir(os.path.join(root, USER, DIST)))
        self.assertTrue(os.path.isfile(os.path.join(root, USER, "sitecustomize.py")))


class TestScan(Case):
    def _main(self, root, state, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = S.main(["--root", root, "--state", state, "--no-posture", *args])
        text = buf.getvalue()
        payload = json.loads(text) if args and args[-1] != "report" and "--json" not in args else None
        if args[:1] == ("report",) and "--json" in args:
            payload = json.loads(text)
        return code, text, payload

    def test_cook_is_a_current_finding_after_baseline_and_absent_from_the_finding_list_before_it(self):
        root, state = self.tree()
        plant(root, f"{USER}/cook.pth", b"COOK")
        code, _text, payload = self._main(root, state, "scan")
        self.assertEqual(code, 3)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["advisories"]["status"], "no_baseline")
        phrases = [prod["phrase"] for prod in payload["advisories"]["products"] if prod.get("product") == "litellm"]
        self.assertEqual(len(phrases), 1)
        self.assertTrue(phrases[0].startswith(A.PHRASE_LITELLM_COOK))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(S.main(["--root", root, "--state", state, "--no-posture", "baseline"]), 0)
        code, _text, payload = self._main(root, state, "scan")
        self.assertEqual(code, 0)
        litellm = [f for f in payload["findings"] if f.get("fact", {}).get("rule") == A.RULE_COOK]
        self.assertEqual(len(litellm), 1)
        self.assertEqual(litellm[0]["severity"], 75)
        self.assertEqual(litellm[0]["status"], "current")
        self.assertTrue(all(not f.get("fact", {}).get("rule", "").startswith("advisory_php")
                            and not f.get("fact", {}).get("rule", "").startswith("advisory_footprint")
                            for f in payload["findings"]))
        code, _text, again = self._main(root, state, "scan")
        self.assertEqual(code, 0)
        self.assertEqual([f["fact"]["rule"] for f in again["findings"] if f.get("fact", {}).get("product") == "litellm"],
                         [A.RULE_COOK])
        code, text, rep = self._main(root, state, "report")
        self.assertEqual(code, 4)
        self.assertIn(A.PHRASE_LITELLM_COOK, text)
        self.assertIn("not checked as a network service", text)
        self.assertIn("ADVISORIES (October 2026 PHP, Ollama, Node.js and LiteLLM checks; footprints are changed since your baseline):", text)
        adv = text.split("ADVISORIES", 1)[1].split("Could not see", 1)[0]
        for word in BANNED:
            self.assertNotIn(word, adv.lower())


if __name__ == "__main__":
    unittest.main()
