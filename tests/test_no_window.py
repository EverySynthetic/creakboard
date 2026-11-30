"""No console windows on Windows (0.6.4 VM run, 2026-11-04): every helper program Creakboard starts must be started with
CREATE_NO_WINDOW, or Windows 11 opens a Terminal window in front of the page for each one.
Run: python3 -I tests/test_no_window.py   (SENTINEL_ROOT points the mutation runner at a mutated copy)"""
import ast, importlib, os, sys, unittest
import unittest.mock
from pathlib import Path

SRC = os.environ.get("SENTINEL_ROOT") or str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, os.path.join(SRC, "src"))
from sentinel_watch import procs  # noqa: E402

PKG = Path(SRC) / "src" / "sentinel_watch"
SPAWNERS = {"run", "Popen", "call", "check_call", "check_output"}


def spawn_calls():
    """(file, line, has_no_window) for every subprocess.<spawner>(...) call in the package."""
    out = []
    for f in sorted(PKG.rglob("*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"), str(f))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in SPAWNERS
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"):
                ok = any(k.arg == "creationflags" and isinstance(k.value, ast.Attribute) and k.value.attr == "NO_WINDOW"
                         for k in node.keywords)
                out.append((f.name, node.lineno, ok))
    return out


class NoWindow(unittest.TestCase):
    def test_constant(self):
        self.assertEqual(procs.CREATE_NO_WINDOW, 0x08000000)
        self.assertEqual(procs.NO_WINDOW, procs.CREATE_NO_WINDOW if os.name == "nt" else 0)

    def test_constant_on_windows(self):
        with unittest.mock.patch.object(os, "name", "nt"):
            m = importlib.reload(procs)
            self.assertEqual(m.NO_WINDOW, 0x08000000)
        importlib.reload(procs)
        self.assertEqual(procs.NO_WINDOW, 0 if os.name != "nt" else 0x08000000)

    def test_every_spawn_has_no_window(self):
        calls = spawn_calls()
        self.assertGreaterEqual(len(calls), 7, "the scan found fewer subprocess calls than exist")
        missing = [f"{f}:{n}" for f, n, ok in calls if not ok]
        self.assertEqual(missing, [], "subprocess call without creationflags=procs.NO_WINDOW opens a console on Windows")

    def test_runner_passes_flag(self):
        from sentinel_watch import posture
        with unittest.mock.patch.object(posture.subprocess, "run") as run, unittest.mock.patch.object(procs, "NO_WINDOW", 0x08000000):
            run.return_value = unittest.mock.Mock(returncode=0, stdout="", stderr="")
            posture.default_runner(["true"], 1)
            self.assertEqual(run.call_args.kwargs.get("creationflags"), 0x08000000)

    def test_real_run_on_this_os(self):
        from sentinel_watch import posture
        rc, out, _ = posture.default_runner([sys.executable, "-c", "print('ok')"], 10)
        self.assertEqual((rc, out.strip()), (0, "ok"))


if __name__ == "__main__":
    unittest.main()
