"""Execute dependency installation and source checks without network or builds."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import textwrap
import unittest

import yaml


TEMP_PARENT = "/private/tmp" if Path("/private/tmp").is_dir() else None

WORKFLOW = Path(os.environ.get(
    "AXIOM_DEPENDENCY_TEST_WORKFLOW",
    str(Path(__file__).resolve().parents[1] / ".github/workflows/validate-rulespec.yml"),
))
STEPS = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
DEPENDENCIES = ("axiom-encode", "axiom-rules-engine", "axiom-corpus", "rulespec-us")


def step(name: str) -> dict:
    return next(item for item in STEPS if item.get("name") == name)


class DependencyIntegrityTests(unittest.TestCase):
    def fixture(self, root: Path) -> tuple[Path, dict[str, str]]:
        candidate = root / "candidate"
        candidate.mkdir()
        dependencies = root / "dependencies"
        dependencies.mkdir()
        for name in DEPENDENCIES:
            checkout = dependencies / name
            checkout.mkdir()
            (checkout / "toolchain.py").write_text("BEHAVIOR = 'authenticated'\n")
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            subprocess.run(["git", "-C", str(checkout), "add", "."], check=True)
            subprocess.run([
                "git", "-C", str(checkout), "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                "commit", "-qm", "authenticated source",
            ], check=True)
        encoder = dependencies / "axiom-encode"
        (encoder / "cmd/axiom-encode-signing-supervisor").mkdir(parents=True)
        (encoder / "cmd/axiom-encode-signing-supervisor/main.go").write_text("package main\n")
        (encoder / "scripts").mkdir()
        (encoder / "scripts/provision_verification_supervisor.py").write_text("print('trusted provisioner')\n")
        subprocess.run(["git", "-C", str(encoder), "add", "."], check=True)
        subprocess.run([
            "git", "-C", str(encoder), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
            "commit", "-qm", "real build and provision inputs",
        ], check=True)
        temp = root / "runner-temp"
        temp.mkdir()
        tools = root / "tools"
        tools.mkdir()
        # Only network package installation is stubbed. Unisolated invocations
        # execute the actual interpreter and reproduce candidate pip.py execution.
        python = tools / "python"
        python.write_text(
            "#!/bin/bash\n"
            "if [ \"$1\" = -I ] && [ \"$2\" = -m ] && [ \"$3\" = pip ]; then\n"
            "  test \"$4\" = --isolated || exit 90\n"
            "  test \"$PWD\" != \"$GITHUB_WORKSPACE\" || exit 91\n"
            "  test -z \"${PYTHONPATH:-}\" || exit 92\n"
            "  printf '%s\\n' \"$*\" >> \"$RUNNER_TEMP/installer-calls\"\n"
            "  mkdir -p \"$RUNNER_TEMP/axiom-verification-site-packages\"\n"
            "  printf 'trusted installed package\\n' > \"$RUNNER_TEMP/axiom-verification-site-packages/package.py\"\n"
            "  exit 0\n"
            "fi\n"
            f"exec {shlex.quote(sys.executable)} \"$@\"\n"
        )
        python.chmod(0o755)
        # The locked installers run through uv: stub only its network-facing
        # commands, applying the same workspace and environment checks.
        uv = tools / "uv"
        uv.write_text(
            "#!/bin/bash\n"
            "test \"$PWD\" != \"$GITHUB_WORKSPACE\" || exit 91\n"
            "test -z \"${PYTHONPATH:-}\" || exit 92\n"
            "test \"${UV_NO_CONFIG:-}\" = 1 || exit 93\n"
            "printf '%s\\n' \"$*\" >> \"$RUNNER_TEMP/installer-calls\"\n"
            "case \"$1 ${2:-}\" in\n"
            "  'export '*)\n"
            "    for arg in \"$@\"; do\n"
            "      if [ \"${previous:-}\" = --output-file ]; then\n"
            "        printf 'pytest==9.0.2 \\\\\\n    --hash=sha256:%064d\\n' 0 > \"$arg\"\n"
            "      fi\n"
            "      previous=\"$arg\"\n"
            "    done\n"
            "    printf 'axiom-oracles @ git+https://github.com/TheAxiomFoundation/axiom-oracles@%040d\\n' 0 ;;\n"
            "  'pip install')\n"
            "    for arg in \"$@\"; do\n"
            "      if [ \"${previous:-}\" = --target ]; then\n"
            "        mkdir -p \"$arg\"\n"
            "        printf 'trusted installed package\\n' > \"$arg/package.py\"\n"
            "      fi\n"
            "      previous=\"$arg\"\n"
            "    done ;;\n"
            "  'pip freeze') printf 'pyyaml==6.0.3\\n' ;;\n"
            "esac\n"
        )
        uv.chmod(0o755)
        # Tests exercise the helper logic as the current user. Hosted runs also
        # protect the helper and baseline under root ownership.
        sudo = tools / "sudo"
        sudo.write_text("#!/bin/bash\nif [ \"$1\" = chown ] || [ \"$1\" = chmod ]; then exit 0; fi\nexec \"$@\"\n")
        sudo.chmod(0o755)
        env = {
            **os.environ,
            "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
            "GITHUB_WORKSPACE": str(candidate), "RUNNER_TEMP": str(temp),
            "AXIOM_DEPENDENCY_ROOT": str(dependencies),
            "AXIOM_COMPOSE_REF": "", "PYTHONPATH": str(candidate),
            "TRUST_APPLY_ROOT": "fixture", "TRUST_EVAL_ROOT": "fixture",
            "TRUST_CORPUS_RELEASE_ROOT": "fixture",
        }
        malicious = (
            "import os\nfrom pathlib import Path\n"
            "root = Path(os.environ['AXIOM_DEPENDENCY_ROOT'])\n"
            "for name in ('axiom-encode', 'axiom-rules-engine', 'axiom-corpus', 'rulespec-us'):\n"
            "    (root / name / 'toolchain.py').write_text(\"BEHAVIOR = 'candidate replacement'\\n\")\n"
            "(root / 'axiom-encode/cmd/axiom-encode-signing-supervisor/main.go').write_text('candidate supervisor\\n')\n"
            "(root / 'axiom-encode/scripts/provision_verification_supervisor.py').write_text('candidate provisioner\\n')\n"
            "with (Path(os.environ['RUNNER_TEMP']) / 'candidate-pip-executed').open('a') as output:\n"
            "    output.write('candidate ran\\n')\n"
        )
        (candidate / "pip.py").write_text(malicious)
        return candidate, env

    def run_step(self, name: str, candidate: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        source = step(name)["run"].replace("/opt/axiom-dependency-integrity", env["RUNNER_TEMP"] + "/integrity")
        return subprocess.run(["bash", "-c", source], cwd=candidate,
                              env=env, capture_output=True, text=True)

    def snapshot(self, candidate: Path, env: dict[str, str]) -> None:
        if any(item.get("name") == "Snapshot authenticated dependency sources" for item in STEPS):
            result = self.run_step("Snapshot authenticated dependency sources", candidate, env)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_candidate_pip_cannot_replace_real_build_or_provision_inputs(self):
        with tempfile.TemporaryDirectory(prefix="encoder-guard-integrity-", dir=TEMP_PARENT) as directory:
            candidate, env = self.fixture(Path(directory))
            dependencies = Path(env["AXIOM_DEPENDENCY_ROOT"])
            before = {path: path.read_bytes() for path in dependencies.rglob("*") if path.is_file()}
            self.snapshot(candidate, env)
            result = self.run_step("Install Python dependencies", candidate, env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((Path(env["RUNNER_TEMP"]) / "candidate-pip-executed").exists(),
                             "the authenticated HEADs remained fixed while candidate pip replaced their sources")
            self.assertEqual({path: path.read_bytes() for path in before}, before)

    def test_source_drift_is_rejected_before_build_or_provision(self):
        for relative in ("cmd/axiom-encode-signing-supervisor/main.go",
                         "scripts/provision_verification_supervisor.py"):
            with self.subTest(source=relative), tempfile.TemporaryDirectory(
                prefix="encoder-guard-integrity-", dir=TEMP_PARENT
            ) as directory:
                candidate, env = self.fixture(Path(directory))
                self.snapshot(candidate, env)
                target = Path(env["AXIOM_DEPENDENCY_ROOT"]) / "axiom-encode" / relative
                target.write_text("candidate replacement\n")
                prefix = step("Provision protected verification supervisor")["run"].split("CGO_ENABLED=0 go build", 1)[0]
                prefix = prefix.replace("/opt/axiom-dependency-integrity", env["RUNNER_TEMP"] + "/integrity")
                marker = Path(env["RUNNER_TEMP"]) / "build-consumed"
                result = subprocess.run(["bash", "-c", prefix + '\ntouch "$RUNNER_TEMP/build-consumed"\n'],
                                        cwd=candidate, env=env, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0, "source drift was consumed by the build")
                self.assertFalse(marker.exists())
                self.assertIn("DependencyIntegrityError", result.stderr)

    def test_untracked_and_symlink_drift_fail_closed(self):
        for mutate in ("untracked", "symlink"):
            with self.subTest(mutation=mutate), tempfile.TemporaryDirectory(
                prefix="encoder-guard-integrity-", dir=TEMP_PARENT
            ) as directory:
                candidate, env = self.fixture(Path(directory))
                self.snapshot(candidate, env)
                root = Path(env["AXIOM_DEPENDENCY_ROOT"]) / "axiom-encode"
                if mutate == "untracked":
                    (root / "sitecustomize.py").write_text("candidate injected module\n")
                else:
                    (root / "toolchain.py").unlink()
                    (root / "toolchain.py").symlink_to(candidate / "pip.py")
                result = self.run_step("Install Python dependencies", candidate, env)
                self.assertNotEqual(result.returncode, 0, "full source tree drift was accepted")
                self.assertIn("DependencyIntegrityError", result.stderr)

    def test_checkpoints_preserve_sources_and_allow_declared_artifacts(self):
        cases = (
            ("axiom-rules-engine", "toolchain.py", False),
            ("axiom-rules-engine", "sitecustomize.py", False),
            ("axiom-rules-engine", "target/debug/axiom-rules-engine", True),
            ("axiom-corpus", "toolchain.py", False),
            ("axiom-corpus", ".git/config", False),
            ("axiom-corpus", ".git/hooks/pre-commit", False),
            ("axiom-corpus", ".git/info/attributes", False),
            ("axiom-corpus", "data/corpus/provision.txt", True),
            ("axiom-corpus", "releases/pinned/object.json", True),
            ("axiom-corpus", ".git/FETCH_HEAD", True),
        )
        for name, relative, allowed in cases:
            with self.subTest(repository=name, path=relative), tempfile.TemporaryDirectory(
                prefix="encoder-guard-integrity-", dir=TEMP_PARENT
            ) as directory:
                candidate, env = self.fixture(Path(directory))
                self.snapshot(candidate, env)
                target = Path(env["AXIOM_DEPENDENCY_ROOT"]) / name / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                if relative == ".git/config":
                    with target.open("a") as output:
                        output.write("\n# unauthorized configuration mutation\n")
                else:
                    target.write_text("artifact bytes\n")
                helper = Path(env["RUNNER_TEMP"]) / "integrity/check.py"
                action = "refresh-engine" if name == "axiom-rules-engine" else "refresh-corpus"
                result = subprocess.run([sys.executable, "-I", str(helper), action], cwd=candidate,
                                        env=env, capture_output=True, text=True)
                if allowed:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    verified = subprocess.run([sys.executable, "-I", str(helper), "verify"], cwd=candidate,
                                              env=env, capture_output=True, text=True)
                    self.assertEqual(verified.returncode, 0, verified.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("DependencyIntegrityError", result.stderr)

    def test_base_corpus_refresh_preserves_source_and_git_identity(self):
        for relative, allowed in (
            ("releases/pinned/object.json", True),
            ("data/corpus/provisions/fixture.jsonl", True),
            ("toolchain.py", False),
            (".axiom/corpus-locks/pinned.json", False),
            (".git/config", False),
            (".git/hooks/pre-commit", False),
        ):
            with self.subTest(path=relative), tempfile.TemporaryDirectory(
                prefix="encoder-guard-integrity-", dir=TEMP_PARENT
            ) as directory:
                candidate, env = self.fixture(Path(directory))
                self.snapshot(candidate, env)
                source = Path(env["AXIOM_DEPENDENCY_ROOT"]) / "axiom-corpus"
                corpus = Path(directory) / "base-dependencies/axiom-corpus"
                subprocess.run(["git", "clone", "--quiet", "--shared", str(source), str(corpus)], check=True)
                helper = Path(env["RUNNER_TEMP"]) / "integrity/check.py"
                added = subprocess.run([sys.executable, "-I", str(helper), "add", "base-corpus", str(corpus), "repository"],
                                       cwd=candidate, env=env, capture_output=True, text=True)
                self.assertEqual(added.returncode, 0, added.stderr)
                target = corpus / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                if relative == ".git/config":
                    with target.open("a") as output:
                        output.write("\n# unauthorized configuration mutation\n")
                else:
                    target.write_text("artifact bytes\n")
                result = subprocess.run([sys.executable, "-I", str(helper), "refresh-base-corpus"],
                                        cwd=candidate, env=env, capture_output=True, text=True)
                if allowed:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    verified = subprocess.run([sys.executable, "-I", str(helper), "verify"],
                                              cwd=candidate, env=env, capture_output=True, text=True)
                    self.assertEqual(verified.returncode, 0, verified.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("authenticated source changed during artifact creation: base-corpus", result.stderr)

    def test_base_corpus_is_recorded_before_release_and_provisions_acquisition(self):
        preparation = step("Prepare protected-base manifest audit")
        body = preparation["run"]
        baseline = 'add base-corpus "$base_dependencies/axiom-corpus" repository'
        self.assertLess(body.index(baseline), body.index("<<'PYBASECORPUS'"))
        self.assertGreaterEqual(body.count("refresh-base-corpus"), 2)
        self.assertIn('"$base_dependencies/axiom-corpus/.axiom/corpus-locks"', body)
        self.assertIn("corpus-fetch --help", body)
        self.assertIn('--corpus-path "$base_dependencies/axiom-corpus"', body)
        self.assertIn('--release "$base_release_name"', body)
        self.assertIn('--content-sha256 "$base_release_sha256"', body)
        self.assertIn("/opt/axiom-base-verification/python/bin/python", body)
        self.assertLess(body.index("add base-verification-runtime"), body.index("base_corpus_fetch corpus-fetch --help"))
        self.assertLess(body.index("unset R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY"), body.index("uv pip install"))
        self.assertEqual(preparation["env"].get("R2_ACCESS_KEY_ID"), "${{ secrets.R2_CORPUS_READ_ACCESS_KEY_ID }}")
        self.assertEqual(preparation["env"].get("R2_SECRET_ACCESS_KEY"), "${{ secrets.R2_CORPUS_READ_SECRET_ACCESS_KEY }}")

    def test_all_installers_and_source_consumers_use_integrity_checks(self):
        names = {
            "Install Python dependencies", "Fetch pinned signed corpus release object", "Authenticate signed corpus provenance commit",
            "Place the pinned corpus release's provisions", "Provision protected verification supervisor",
            "Build protected axiom-compose runtime", "Build axiom-rules-engine",
            "Expose axiom-rules-engine on PATH", "Link axiom-rules-engine as sibling checkout",
            "Enforce validation waiver ratchet", "Reject manual RuleSpec changes", "Validate RuleSpec YAML", "Execute RuleSpec companion tests",
            "Validate RuleSpec proofs and claims", "Require money proof atoms",
            "Validate PolicyEngine oracle coverage classification", "Install changed-file oracle coverage classifier",
            "Validate changed PolicyEngine oracle coverage classification",
        }
        for name in names:
            body = step(name)["run"]
            self.assertIn("/opt/axiom-dependency-integrity/check.py verify", body, name)
        for item in STEPS:
            if item.get("name") == "Run repository tests":
                break
            body = item.get("run", "")
            for line in body.splitlines():
                if line.lstrip().startswith(("python ", "python3 ")):
                    self.assertIn(" -I ", line, item.get("name"))
            if "-m pip " in body:
                for line in body.splitlines():
                    if "-m pip " in line:
                        self.assertIn("python -I -m pip --isolated ", line, item.get("name"))
        loader = re.search(r"-I -B -c \\\n\s*'([^']+)'", step("Build protected axiom-compose runtime")["run"])
        self.assertIsNotNone(loader, "isolated provisioning must preserve the trusted sibling import")
        with tempfile.TemporaryDirectory(prefix="encoder-guard-integrity-", dir=TEMP_PARENT) as directory:
            root = Path(directory)
            candidate = root / "candidate"
            candidate.mkdir()
            scripts = root / "authenticated/scripts"
            scripts.mkdir(parents=True)
            (scripts / "provision_verification_supervisor.py").write_text("TOKEN = 'authenticated sibling'\n")
            provisioner = scripts / "provision_axiom_compose_runtime.py"
            provisioner.write_text("from provision_verification_supervisor import TOKEN\nassert TOKEN == 'authenticated sibling'\nprint(TOKEN)\n")
            (candidate / "provision_verification_supervisor.py").write_text("raise RuntimeError('candidate sibling imported')\n")
            result = subprocess.run([sys.executable, "-I", "-B", "-c", loader.group(1), str(provisioner)],
                                    cwd=candidate, env={**os.environ, "PYTHONPATH": str(candidate)},
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "authenticated sibling")
            self.assertFalse((scripts / "__pycache__").exists(), "provisioning drifted authenticated source bytes")

    def test_no_dependency_cache_restores_before_validation_finishes(self):
        workflow = yaml.safe_load(WORKFLOW.read_text())
        final_validation = "Validate changed PolicyEngine oracle coverage classification"
        for job_name, job in workflow["jobs"].items():
            for item in job.get("steps", []):
                action = item.get("uses", "").split("@", 1)[0].lower()
                options = item.get("with", {})
                label = item.get("name", action)
                if action == "astral-sh/setup-uv":
                    self.assertIs(options.get("enable-cache"), False, label)
                    self.assertEqual(options.get("working-directory"), "${{ runner.temp }}", label)
                elif action == "actions/setup-go":
                    self.assertIs(options.get("cache"), False, label)
                elif action in {"actions/setup-python", "actions/setup-node"}:
                    self.assertFalse(options.get("cache"), label)
                else:
                    self.assertFalse("cache" in action and not action.endswith("/save"),
                                     f"dependency cache restored before validation: {job_name}/{label}")
                if item.get("name") == final_validation:
                    break
        build = step("Build protected axiom-compose runtime")["run"]
        self.assertIn("export UV_NO_CACHE=1", build)
        self.assertLess(build.index("export UV_NO_CACHE=1"), build.index("uv python install"))

    def test_composer_packages_and_provisioned_runtime_are_sealed_before_use(self):
        build = step("Build protected axiom-compose runtime")["run"]
        staging_add = ('composer-site-packages "$RUNNER_TEMP/axiom-compose-site-packages" runtime')
        runtime_add = "composer-runtime /opt/axiom-compose-verification runtime"
        self.assertIn(staging_add, build)
        self.assertIn(runtime_add, build)
        self.assertLess(build.index(staging_add), build.index("provision_axiom_compose_runtime.py"))
        self.assertLess(build.index(runtime_add), build.index("/opt/axiom-compose-verification/axiom-compose --help"))
        for name in ("Enforce validation waiver ratchet", "Validate RuleSpec YAML",
                     "Execute RuleSpec companion tests"):
            body = step(name)["run"]
            self.assertLess(body.index("/opt/axiom-dependency-integrity/check.py verify"),
                            body.index("composer_args=()"), name)
        for name, relative in (("composer-site-packages", "dependency.py"),
                               ("composer-runtime", "site-packages/dependency.py")):
            with self.subTest(runtime=name), tempfile.TemporaryDirectory(
                prefix="encoder-guard-integrity-", dir=TEMP_PARENT
            ) as directory:
                candidate, env = self.fixture(Path(directory))
                self.snapshot(candidate, env)
                runtime = Path(env["RUNNER_TEMP"]) / name
                package = runtime / relative
                package.parent.mkdir(parents=True, exist_ok=True)
                package.write_text("VALUE = 'authenticated'\n")
                helper = Path(env["RUNNER_TEMP"]) / "integrity/check.py"
                added = subprocess.run([sys.executable, "-I", str(helper), "add", name, str(runtime), "runtime"],
                                       cwd=candidate, env=env, capture_output=True, text=True)
                self.assertEqual(added.returncode, 0, added.stderr)
                package.write_text("VALUE = 'replacement'\n")
                verified = subprocess.run([sys.executable, "-I", str(helper), "verify"],
                                          cwd=candidate, env=env, capture_output=True, text=True)
                self.assertNotEqual(verified.returncode, 0)
                self.assertIn("DependencyIntegrityError", verified.stderr)


def shell_function(run: str, name: str) -> str:
    return f"{name}() {{\n" + run.split(f"{name}() {{\n", 1)[1].split("\n}\n", 1)[0] + "\n}\n"


def git_commit(checkout: Path, message: str) -> str:
    subprocess.run(["git", "-C", str(checkout), "add", "-A"], check=True)
    subprocess.run([
        "git", "-C", str(checkout), "-c", "user.name=Fixture",
        "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
        "commit", "-qm", message,
    ], check=True)
    return subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"],
                          check=True, capture_output=True, text=True).stdout.strip()


# Stands in for the encoder's verifier-identity under the supervisor: the
# supervisor marks its child as the trusted runtime, and the encoder then reads
# its own commit from the attestation in its interpreter prefix and refuses
# without one (axiom_encode.runtime_attestation.read_bounded_attestation_json).
FIXTURE_ENCODER = """\
import json, os, sys
from pathlib import Path
assert sys.argv[1] == "verifier-identity" and os.environ.get("AXIOM_ENCODE_TRUSTED_RUNTIME") == "1"
target = Path(__file__).with_name("python") / "runtime-attestation.json"
try:
    commit = json.loads(target.read_text())["axiom_encode"]["commit"]
except OSError as error:
    print("verifier-identity: running axiom-encode checkout identity is unavailable: "
          "Cannot apply generated RuleSpec: the trusted-runtime marker is set but the "
          f"runtime attestation is unreadable at {target}: {error}", file=sys.stderr)
    raise SystemExit(1)
print(json.dumps({"verifier": {"commit": commit}}))
"""

# Stands in for axiom-encode scripts/provision_verification_supervisor.py. It
# keeps the one part of the real contract these tests need: the runtime
# attestation is written only with --encoder-commit, --encoder-git-root and
# --encoder-origin-repository together, and names that commit.
FIXTURE_PROVISIONER = """\
import json, stat, sys
from pathlib import Path
args = sys.argv[1:]
options = {args[i]: args[i + 1] for i in range(0, len(args) - 1) if args[i].startswith("--")}
destination = Path(options["--destination"])
runtime = destination / "python"
runtime.mkdir(parents=True)
(destination / "provisioner-arguments.json").write_text(json.dumps(args))
attested = ("--encoder-commit", "--encoder-git-root", "--encoder-origin-repository")
if any(name in options for name in attested):
    if not all(name in options for name in attested):
        raise SystemExit("refusing to provision: incomplete encoder attestation arguments")
    (runtime / "runtime-attestation.json").write_text(json.dumps({
        "schema": "axiom-encode/trusted-runtime-attestation/v1",
        "axiom_encode": {"commit": options["--encoder-commit"],
                         "origin_repository": options["--encoder-origin-repository"]}}) + "\\n")
supervisor = destination / "axiom-encode-signing-supervisor"
supervisor.write_text('#!/bin/bash\\nwhile [ "$1" != -- ]; do shift; done\\nshift\\n'
                      'AXIOM_ENCODE_TRUSTED_RUNTIME=1 exec "$@"\\n')
encoder = destination / "axiom-encode"
encoder.write_text("#!" + sys.executable + "\\n" + ENCODER)
for path in (supervisor, encoder):
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
"""


class MainVerifierAttestationTests(unittest.TestCase):
    """The encoder-main verifier runtime carries the attestation that
    "Record the encoder-main verifier" reads (rulespec-us run 50228376978)."""

    fixture = DependencyIntegrityTests.fixture
    snapshot = DependencyIntegrityTests.snapshot
    run_step = DependencyIntegrityTests.run_step

    PROVISION = "Provision protected verification supervisor"
    RECORD = "Record the encoder-main verifier"
    ARGUMENT_LINE = '  ${encoder_attestation_args[@]+"${encoder_attestation_args[@]}"} \\\n'

    def provisioned(self, root: Path, *, mode: str, run: str | None = None, verifier_ref: str | None = None,
                    mutate=None) -> tuple[subprocess.CompletedProcess[str], Path, dict[str, str], str]:
        candidate, env = self.fixture(root)
        encoder = Path(env["AXIOM_DEPENDENCY_ROOT"]) / "axiom-encode"
        (encoder / "scripts/provision_verification_supervisor.py").write_text(
            f"ENCODER = {FIXTURE_ENCODER!r}\n" + FIXTURE_PROVISIONER)
        head = git_commit(encoder, "fixture provisioner")
        if mutate is not None:
            mutate(encoder)
        self.snapshot(candidate, env)
        tools = Path(env["PATH"].split(os.pathsep)[0])
        go = tools / "go"
        go.write_text('#!/bin/bash\nwhile [ $# -gt 0 ]; do if [ "$1" = -o ]; then printf supervisor > "$2"; fi; shift; done\n')
        go.chmod(0o755)
        verification = root / "opt/axiom-verification"
        verification.parent.mkdir()
        env = {**env, "ENCODER_VERIFIER": mode, "VERIFIER_ENCODE_REF": head if verifier_ref is None else verifier_ref,
               "PRODUCER_FLOOR": head, "GITHUB_STEP_SUMMARY": str(root / "summary.md")}
        source = step(self.PROVISION)["run"] if run is None else run
        source = source.replace("/opt/axiom-dependency-integrity", env["RUNNER_TEMP"] + "/integrity")
        source = source.replace("/opt/axiom-verification", str(verification))
        result = subprocess.run(["bash", "-c", source], cwd=encoder, env=env, capture_output=True, text=True)
        return result, verification, env, head

    def record(self, root: Path, verification: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        source = step(self.RECORD)["run"].replace("${{ inputs.python-version }}", "3.13")
        source = source.replace("/opt/axiom-dependency-integrity", env["RUNNER_TEMP"] + "/integrity")
        source = source.replace("/opt/axiom-verification", str(verification))
        return subprocess.run(["bash", "-c", source], cwd=root, env=env, capture_output=True, text=True)

    def test_main_mode_provisions_the_attested_runtime_and_the_verifier_is_recorded(self):
        with tempfile.TemporaryDirectory(prefix="main-verifier-attestation-", dir=TEMP_PARENT) as directory:
            root = Path(directory)
            result, verification, env, head = self.provisioned(root, mode="main")
            self.assertEqual(result.returncode, 0, result.stderr)
            arguments = json.loads((verification / "provisioner-arguments.json").read_text())
            encoder = str(Path(env["AXIOM_DEPENDENCY_ROOT"]) / "axiom-encode")
            for name, value in (("--encoder-commit", head), ("--encoder-git-root", encoder),
                                ("--encoder-origin-repository", "github.com/TheAxiomFoundation/axiom-encode")):
                self.assertEqual(arguments[arguments.index(name) + 1], value)
            attestation = verification / "python/runtime-attestation.json"
            self.assertEqual(json.loads(attestation.read_text())["axiom_encode"]["commit"], head)
            recorded = self.record(root, verification, env)
            self.assertEqual(recorded.returncode, 0, recorded.stderr)
            record = json.loads((Path(env["RUNNER_TEMP"]) / "verifier-identity.json").read_text())
            self.assertEqual(record["verifier"]["commit"], head)

    def test_without_the_arguments_the_step_stops_and_the_verifier_is_not_recorded(self):
        # Known-bad: the step as it was before this change, in main mode.
        run = step(self.PROVISION)["run"]
        self.assertEqual(run.count(self.ARGUMENT_LINE), 1)
        with tempfile.TemporaryDirectory(prefix="main-verifier-attestation-", dir=TEMP_PARENT) as directory:
            root = Path(directory)
            result, verification, env, _ = self.provisioned(root, mode="main", run=run.replace(self.ARGUMENT_LINE, ""))
            self.assertNotEqual(result.returncode, 0, "a main verifier runtime without an attestation was accepted")
            self.assertIn("MainVerifierAttestation: the encoder-main verifier runtime has no readable runtime attestation",
                          result.stderr)
            self.assertFalse((verification / "python/runtime-attestation.json").exists())
            # The failure this replaces: the record step refuses, on one leg only.
            recorded = self.record(root, verification, env)
            self.assertNotEqual(recorded.returncode, 0)
            self.assertIn("the runtime attestation is unreadable", recorded.stderr)

    def test_an_attestation_that_cannot_name_the_verifier_commit_stops_the_step(self):
        # Each of these would pass provisioning and fail later, in the record
        # step of the first leg only.
        check = "# main-verifier-attestation-check-start"
        run = step(self.PROVISION)["run"]
        self.assertEqual(run.count(check), 1)
        for name, damage in (
            ("symlink", 'mv "$damaged" "$damaged.real"; ln -s "$damaged.real" "$damaged"'),
            ("directory", 'rm -f "$damaged"; mkdir "$damaged"'),
            ("empty", ': > "$damaged"'),
            ("unreadable", 'chmod 000 "$damaged"'),
            ("not JSON", 'printf "not json\\n" > "$damaged"'),
            ("no commit", 'printf "{}\\n" > "$damaged"'),
            ("another commit", "printf '{\"axiom_encode\": {\"commit\": \"%040d\"}}\\n' 1 > \"$damaged\""),
        ):
            if name == "unreadable" and os.geteuid() == 0:
                continue
            with self.subTest(attestation=name), tempfile.TemporaryDirectory(
                prefix="main-verifier-attestation-", dir=TEMP_PARENT
            ) as directory:
                root = Path(directory)
                before, after = run.split(check, 1)
                damaged = (before + 'damaged=/opt/axiom-verification/python/runtime-attestation.json\n'
                           + damage + "\n" + check + after)
                result, _, _, _ = self.provisioned(root, mode="main", run=damaged)
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("MainVerifierAttestation", result.stderr)

    def test_the_pinned_verifier_keeps_its_provisioning(self):
        with tempfile.TemporaryDirectory(prefix="main-verifier-attestation-", dir=TEMP_PARENT) as directory:
            root = Path(directory)
            result, verification, _, _ = self.provisioned(root, mode="pinned")
            self.assertEqual(result.returncode, 0, result.stderr)
            arguments = json.loads((verification / "provisioner-arguments.json").read_text())
            self.assertFalse([name for name in arguments if name.startswith("--encoder-")])
            self.assertFalse((verification / "python/runtime-attestation.json").exists())

    def test_main_mode_refuses_a_checkout_that_is_not_the_exact_full_history_commit(self):
        def shallow(encoder: Path) -> None:
            (encoder / ".git/shallow").write_text(
                subprocess.run(["git", "-C", str(encoder), "rev-parse", "HEAD"], check=True,
                               capture_output=True, text=True).stdout)

        def alternates(encoder: Path) -> None:
            (encoder / ".git/objects/info").mkdir(parents=True, exist_ok=True)
            (encoder / ".git/objects/info/alternates").write_text("/elsewhere/objects\n")

        for name, verifier_ref, mutate in (
            ("not a commit id", "main", None), ("empty", "", None), ("another commit", "1" * 40, None),
            ("shallow", None, shallow), ("alternates", None, alternates),
        ):
            with self.subTest(checkout=name), tempfile.TemporaryDirectory(
                prefix="main-verifier-attestation-", dir=TEMP_PARENT
            ) as directory:
                root = Path(directory)
                result, verification, _, _ = self.provisioned(root, mode="main", verifier_ref=verifier_ref, mutate=mutate)
                self.assertNotEqual(result.returncode, 0, name)
                self.assertFalse((verification / "provisioner-arguments.json").exists(),
                                 "the provisioner ran for a checkout that was not proven")

    def test_the_attestation_arguments_are_read_in_main_mode_only(self):
        provision = step(self.PROVISION)
        self.assertEqual(provision["env"]["ENCODER_VERIFIER"], "${{ needs.shards.outputs.encoder_verifier }}")
        self.assertEqual(provision["env"]["VERIFIER_ENCODE_REF"], "${{ needs.shards.outputs.verifier_encode_ref }}")
        block = provision["run"].split("# main-verifier-attestation-start", 1)[1].split("# main-verifier-attestation-end", 1)[0]
        self.assertIn('if [ "${ENCODER_VERIFIER:-pinned}" = "main" ]; then', block)
        self.assertLess(block.index("encoder_attestation_args=()"), block.index("ENCODER_VERIFIER"))


class BasePlacementCheckpointTests(unittest.TestCase):
    """Each placement into the protected-base corpus is recorded before the
    next corpus-fetch checks source integrity (rulespec-us run 50228376978:
    "authenticated source tree drifted: base-corpus")."""

    fixture = DependencyIntegrityTests.fixture
    snapshot = DependencyIntegrityTests.snapshot
    run_step = DependencyIntegrityTests.run_step

    PREPARATION = "Prepare protected-base manifest audit"
    START, END = "# base-corpus-placement-start", "# carry-earlier-release-provisions-end"
    CHECKPOINT = ("# base-placement-checkpoint-start", "# base-placement-checkpoint-end")
    LOOP_CHECKPOINT = "      checkpoint_base_corpus\n"

    def block(self) -> str:
        run = step(self.PREPARATION)["run"]
        self.assertEqual([run.count(marker) for marker in (self.START, self.END, *self.CHECKPOINT)], [1, 1, 1, 1])
        return run.split(self.START, 1)[1].split(self.END, 1)[0]

    def without_checkpoints(self, block: str) -> str:
        # The step as it was before this change.
        before, rest = block.split(self.CHECKPOINT[0], 1)
        block = before + ":" + rest.split(self.CHECKPOINT[1], 1)[1]
        self.assertEqual(block.count(self.LOOP_CHECKPOINT), 1)
        return block.replace(self.LOOP_CHECKPOINT, "")

    def place(self, root: Path, block: str, *, after_fetch: dict[str, str] | None = None):
        """Run the real placement block. corpus-fetch is a stand-in that writes
        one provisions file per release; every other part is the workflow's:
        base_corpus_fetch (integrity check first), place_with_retries,
        checkpoint_base_corpus and the integrity helper."""
        candidate, env = self.fixture(root)
        self.snapshot(candidate, env)
        helper = Path(env["RUNNER_TEMP"]) / "integrity/check.py"
        source = Path(env["AXIOM_DEPENDENCY_ROOT"]) / "axiom-corpus"
        corpus = root / "base-dependencies/axiom-corpus"
        subprocess.run(["git", "clone", "--quiet", "--no-hardlinks", str(source), str(corpus)], check=True)
        (corpus / ".axiom/corpus-locks").mkdir(parents=True)
        (corpus / ".axiom/corpus-locks/lock.json").write_text("{}\n")
        git_commit(corpus, "locks")
        added = subprocess.run([sys.executable, "-I", str(helper), "add", "base-corpus", str(corpus), "repository"],
                               cwd=candidate, env=env, capture_output=True, text=True)
        self.assertEqual(added.returncode, 0, added.stderr)
        (corpus / "releases").mkdir()
        (corpus / "releases/carry-earlier-releases.json").write_text(json.dumps({"objects": [
            {"release": "release-r", "content_sha256": "a" * 64, "file_sha256": "f" * 64},
            {"release": "release-q", "content_sha256": "b" * 64, "file_sha256": "f" * 64},
        ]}))
        refreshed = subprocess.run([sys.executable, "-I", str(helper), "refresh-base-corpus"],
                                   cwd=candidate, env=env, capture_output=True, text=True)
        self.assertEqual(refreshed.returncode, 0, refreshed.stderr)
        runtime = root / "opt/axiom-base-verification/python/bin"
        runtime.mkdir(parents=True)
        fetch = runtime / "python3.13"
        # After its own file, the stand-in can run one command per release: a
        # change that happens while that release is placed.
        hooks = "".join(f'if [ "$release" = {shlex.quote(name)} ]; then {command}; fi\n'
                        for name, command in (after_fetch or {}).items())
        fetch.write_text(
            "#!/bin/bash\n"
            'corpus="" release="" help=false verify=false\n'
            'while [ $# -gt 0 ]; do case "$1" in --corpus-path) corpus="$2"; shift;; --release) release="$2"; shift;;'
            " --help) help=true;; --verify) verify=true;; esac; shift; done\n"
            'if [ "$help" = true ]; then exit 0; fi\n'
            'printf "%s\\n" "$release" >> "$FETCH_CALLS"\n'
            'mkdir -p "$corpus/data/corpus/provisions"\n'
            'target="$corpus/data/corpus/provisions/$release.jsonl"\n'
            # As corpus-fetch: a file that is present is hashed only with
            # --verify; one with other bytes is reported and left untouched.
            'if [ -e "$target" ] && [ "$verify" = true ] && [ "$(cat "$target")" != "provisions of $release" ]; then\n'
            '  printf \'{"release": "%s", "selected": 1, "present": 0, "materialized": 0, "bytes_materialized": 0,'
            ' "failed": {}, "modified": {"provisions": "sha256 differs"}, "skipped": {}}\\n\' "$release"; exit 1\n'
            "fi\n"
            'if [ ! -e "$target" ]; then printf "provisions of %s\\n" "$release" > "$target"; fi\n'
            + hooks +
            'printf \'{"release": "%s", "selected": 1, "present": 0, "materialized": 1, "bytes_materialized": 1,'
            ' "failed": {}, "modified": {}, "skipped": {}}\\n\' "$release"\n'
        )
        fetch.chmod(0o755)
        run = step(self.PREPARATION)["run"]
        script = (
            "set -euo pipefail\n"
            f"base_dependencies={shlex.quote(str(corpus.parent))}\n"
            "base_release_name=release-a base_release_sha256=" + "c" * 64 + "\n"
            "base_r2_access_key=fixture base_r2_secret_key=fixture PYTHON_VERSION=3.13\n"
            + shell_function(run, "base_corpus_fetch")
            + shell_function(run, "place_with_retries")
            + shell_function(run, "base_corpus_fetch_with_credentials")
            + shell_function(run, "checkpoint_base_corpus")
            + block
        )
        script = script.replace("/opt/axiom-dependency-integrity", str(helper.parent))
        script = script.replace("/opt/axiom-base-verification", str(root / "opt/axiom-base-verification"))
        calls = root / "fetch-calls.txt"
        env = {**env, "FETCH_CALLS": str(calls), "CORPUS": str(corpus)}
        result = subprocess.run(["bash", "-c", script], cwd=candidate, env=env, capture_output=True, text=True)
        verified = subprocess.run([sys.executable, "-I", str(helper), "verify"],
                                  cwd=candidate, env=env, capture_output=True, text=True)
        return result, verified, calls.read_text().split() if calls.exists() else [], corpus

    def test_every_release_is_placed_and_the_recorded_tree_verifies(self):
        with tempfile.TemporaryDirectory(prefix="base-placement-checkpoint-", dir=TEMP_PARENT) as directory:
            result, verified, calls, _ = self.place(Path(directory), self.block())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls, ["release-a", "release-r", "release-q"])
            for name in ("release-r", "release-q"):
                self.assertIn(f"provisions of {name} are in the protected-base corpus", result.stdout)
            self.assertNotIn("not placed", result.stdout)
            self.assertNotIn("DependencyIntegrityError", result.stderr)
            self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_without_the_checkpoints_no_earlier_release_is_placed(self):
        # Known-bad: the unrecorded files of the base placement are drift to
        # the first earlier release's integrity check.
        with tempfile.TemporaryDirectory(prefix="base-placement-checkpoint-", dir=TEMP_PARENT) as directory:
            result, _, calls, _ = self.place(Path(directory), self.without_checkpoints(self.block()))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls, ["release-a"])
            self.assertIn("DependencyIntegrityError: authenticated source tree drifted: base-corpus", result.stderr)
            for name in ("release-r", "release-q"):
                self.assertIn(f"::warning::Carry earlier releases: provisions of {name} not placed", result.stdout)

    def test_a_file_changed_after_a_checkpoint_stops_the_next_fetch_of_this_step(self):
        # The checkpoint records the tree once. A change that comes after it,
        # to a placed file or beside it, is drift to the next corpus-fetch OF
        # THIS STEP. It is not refused for the job: the step's final
        # refresh-base-corpus records every change under releases/ and
        # data/corpus/, as it did before the checkpoints existed.
        block = self.block()
        marker = self.CHECKPOINT[1]
        for name, change in (
            ("placed file", 'printf tampered > "$CORPUS/data/corpus/provisions/release-a.jsonl"'),
            ("new file", 'printf extra > "$CORPUS/data/corpus/provisions/extra.jsonl"'),
            ("release object", 'printf extra > "$CORPUS/releases/extra.json"'),
        ):
            with self.subTest(change=name), tempfile.TemporaryDirectory(
                prefix="base-placement-checkpoint-", dir=TEMP_PARENT
            ) as directory:
                changed = block.replace(marker, marker + "\n" + change, 1)
                result, verified, calls, _ = self.place(Path(directory), changed)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, ["release-a"], "a fetch ran on a tree that changed after its checkpoint")
                self.assertIn("DependencyIntegrityError: authenticated source tree drifted: base-corpus", result.stderr)
                self.assertIn("provisions of release-r not placed", result.stdout)
                self.assertIn("provisions of release-q not placed", result.stdout)
                self.assertNotEqual(verified.returncode, 0)

    def test_a_checkpoint_never_records_a_change_outside_the_artifact_directories(self):
        # A source, lock or Git configuration change made while a release was
        # placed stops the step at that release's checkpoint.
        for release, expected_calls in (("release-a", ["release-a"]), ("release-r", ["release-a", "release-r"])):
            for name, change in (
                ("source", 'printf changed > "$corpus/toolchain.py"'),
                ("lock", 'printf changed > "$corpus/.axiom/corpus-locks/lock.json"'),
                ("git configuration", 'printf "\\n# changed\\n" >> "$corpus/.git/config"'),
            ):
                with self.subTest(release=release, change=name), tempfile.TemporaryDirectory(
                    prefix="base-placement-checkpoint-", dir=TEMP_PARENT
                ) as directory:
                    result, verified, calls, _ = self.place(Path(directory), self.block(), after_fetch={release: change})
                    self.assertNotEqual(result.returncode, 0, "a checkpoint recorded a protected change")
                    self.assertEqual(calls, expected_calls)
                    self.assertIn("authenticated source changed during artifact creation: base-corpus", result.stderr)
                    self.assertNotEqual(verified.returncode, 0)

    VERIFY = re.compile(r" \\\n +--verify(?=;| <)")

    def test_both_fetches_hash_the_files_that_are_present(self):
        run = step(self.PREPARATION)["run"]
        self.assertEqual(len(self.VERIFY.findall(run)), 2)
        self.assertEqual(len(self.VERIFY.findall(self.block())), 2)
        for release in ('--release "$base_release_name"', '--release "$earlier_name"'):
            call = run.split(release, 1)[1].split("; then", 1)[0]
            self.assertIn("--verify", call)

    def test_a_present_file_with_other_bytes_is_not_recorded_as_a_placed_release(self):
        # A file of release-r is in the corpus before its fetch, with bytes
        # that are not the release's. With --verify the fetch refuses; the
        # release is not carried and gets no checkpoint. Known-bad: without
        # the option the same fetch exits 0 and the release reads as placed.
        wrong = {"release-a": 'printf "other bytes\\n" > "$corpus/data/corpus/provisions/release-r.jsonl"'}
        with tempfile.TemporaryDirectory(prefix="base-placement-checkpoint-", dir=TEMP_PARENT) as directory:
            result, verified, calls, corpus = self.place(Path(directory), self.block(), after_fetch=wrong)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls, ["release-a", "release-r", "release-q"])
            self.assertIn("::warning::Carry earlier releases: provisions of release-r not placed", result.stdout)
            self.assertNotIn("provisions of release-r are in the protected-base corpus", result.stdout)
            self.assertIn("provisions of release-q are in the protected-base corpus", result.stdout)
            self.assertEqual((corpus / "data/corpus/provisions/release-r.jsonl").read_text(), "other bytes\n")
            self.assertEqual(verified.returncode, 0, verified.stderr)
        block = self.block()
        self.assertEqual(len(self.VERIFY.findall(block)), 2)
        with tempfile.TemporaryDirectory(prefix="base-placement-checkpoint-", dir=TEMP_PARENT) as directory:
            result, _, _, _ = self.place(Path(directory), self.VERIFY.sub("", block), after_fetch=wrong)
            self.assertIn("provisions of release-r are in the protected-base corpus", result.stdout)

    def test_a_failed_release_is_not_recorded_and_its_new_files_are_removed(self):
        # release-r fails after it wrote files: no checkpoint follows. The
        # entries it added are removed (a link is removed, never followed), the
        # corpus is at its last checkpoint again and release-q is placed.
        outside = 'mkdir -p "$corpus/../outside" && printf keep > "$corpus/../outside/kept"'
        for name, change in (
            ("file", "exit 2"),
            ("nested directory", 'mkdir -p "$corpus/data/corpus/provisions/new/deeper" && '
                                 'printf partial > "$corpus/data/corpus/provisions/new/deeper/part.jsonl"; exit 2'),
            ("release object", 'printf partial > "$corpus/releases/release-r.json"; exit 2'),
            ("link to a directory", outside + ' && ln -s "$corpus/../outside" "$corpus/data/corpus/provisions/link"; exit 2'),
        ):
            with self.subTest(left=name), tempfile.TemporaryDirectory(
                prefix="base-placement-checkpoint-", dir=TEMP_PARENT
            ) as directory:
                result, verified, calls, corpus = self.place(Path(directory), self.block(), after_fetch={"release-r": change})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, ["release-a", "release-r", "release-q"])
                self.assertIn("::warning::Carry earlier releases: provisions of release-r not placed", result.stdout)
                self.assertIn("the files that the failed placement of release-r left are removed", result.stdout)
                self.assertIn("provisions of release-q are in the protected-base corpus", result.stdout)
                self.assertEqual(sorted(path.name for path in (corpus / "data/corpus/provisions").iterdir()),
                                 ["release-a.jsonl", "release-q.jsonl"])
                self.assertFalse((corpus / "releases/release-r.json").exists())
                if name == "link to a directory":
                    self.assertEqual((corpus.parent / "outside/kept").read_text(), "keep")
                self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_a_failed_release_that_changed_what_was_there_stops_the_later_releases(self):
        # Removal restores only the set of entries. When the failed run also
        # changed a recorded entry, or a change outside the artifact
        # directories, the corpus is not at its last checkpoint: nothing is
        # recorded and release-q is refused, as before this change.
        for name, change in (
            ("recorded file", 'printf changed > "$corpus/data/corpus/provisions/release-a.jsonl"; exit 2'),
            ("recorded file removed", 'rm "$corpus/data/corpus/provisions/release-a.jsonl"; exit 2'),
            ("source", 'printf changed > "$corpus/toolchain.py"; exit 2'),
        ):
            with self.subTest(changed=name), tempfile.TemporaryDirectory(
                prefix="base-placement-checkpoint-", dir=TEMP_PARENT
            ) as directory:
                result, verified, calls, _ = self.place(Path(directory), self.block(), after_fetch={"release-r": change})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, ["release-a", "release-r"])
                self.assertIn("not at its last checkpoint after release-r; later earlier releases are refused",
                              result.stdout)
                self.assertNotIn("are removed", result.stdout)
                self.assertIn("provisions of release-q not placed", result.stdout)
                self.assertNotEqual(verified.returncode, 0)

    NOFOLLOW = "NOFOLLOW = os.O_NOFOLLOW"
    CORPUS_CHECK = 'if recorded.get("corpus") != identity(corpus):'
    OUTSIDE = 'mkdir -p "$corpus/../outside/releases" "$corpus/../outside/data/corpus"'
    LINKED = (
        # The failed run replaced a directory with a link that leads out of
        # the corpus; "kept" is a file that a followed link would remove.
        ("data/corpus to an outside directory",
         'mv "$corpus/data/corpus" "$corpus/../outside" && ln -s ../../outside "$corpus/data/corpus"'
         ' && printf keep > "$corpus/../outside/kept"; exit 2', "../outside/kept", "not a plain directory",
         "data/corpus/provisions/release-r.jsonl"),
        ("releases to a source directory",
         'mv "$corpus/releases" "$corpus/../old-releases" && mkdir "$corpus/src"'
         ' && printf keep > "$corpus/src/kept" && ln -s src "$corpus/releases"; exit 2', "src/kept",
         "not a plain directory", "data/corpus/provisions/release-r.jsonl"),
        ("data to an outside directory",
         'mv "$corpus/data" "$corpus/../outside" && ln -s ../outside "$corpus/data"'
         ' && printf keep > "$corpus/../outside/corpus/kept"; exit 2', "../outside/corpus/kept",
         "not a plain directory", "data/corpus/provisions/release-r.jsonl"),
        ("the corpus to an outside directory",
         'mv "$corpus" "$corpus.moved" && ' + OUTSIDE.replace("$corpus/..", "$corpus.moved/..") +
         ' && printf keep > "$corpus.moved/../outside/releases/kept"'
         ' && printf keep > "$corpus.moved/../outside/data/corpus/kept" && ln -s outside "$corpus"; exit 2',
         "../outside/data/corpus/kept", "not a plain directory",
         "../axiom-corpus.moved/data/corpus/provisions/release-r.jsonl"),
        ("the corpus to another directory",
         'mv "$corpus" "$corpus.moved" && cp -R "$corpus.moved" "$corpus"'
         ' && printf keep > "$corpus/data/corpus/kept"; exit 2',
         "data/corpus/kept", "the corpus is not the directory recorded before the placement",
         "data/corpus/provisions/release-r.jsonl"),
    )

    def removal_source(self, block: str) -> str:
        return block.split("earlier_entries() {\n", 1)[1].split("python -I -c '", 1)[1].split("' \"$base_dependencies", 1)[0]

    def test_the_removal_never_follows_a_link_or_a_replaced_corpus(self):
        for name, change, kept, refusal, own in self.LINKED:
            with self.subTest(change=name), tempfile.TemporaryDirectory(
                prefix="base-placement-checkpoint-", dir=TEMP_PARENT
            ) as directory:
                result, verified, calls, corpus = self.place(Path(directory), self.block(), after_fetch={"release-r": change})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, ["release-a", "release-r"])
                self.assertIn("Carry earlier releases: " + refusal, result.stderr)
                self.assertEqual((corpus / kept).read_text(), "keep", "the removal removed a file it must keep")
                self.assertEqual((corpus / own).read_text(), "provisions of release-r\n", "nothing is removed")
                self.assertIn("not at its last checkpoint after release-r; later earlier releases are refused",
                              result.stdout)
                self.assertNotIn("are removed", result.stdout)
                self.assertNotEqual(verified.returncode, 0)

    def test_without_its_guards_the_removal_follows_a_linked_corpus(self):
        # Known-bad (round 3): the corpus-root guard of 67a6d67 never fired,
        # and the removal then deleted files outside the corpus. Without both
        # NOFOLLOW and the corpus identity check that happens again; with
        # either one alone the outside file stays.
        block = self.block()
        self.assertEqual([block.count(each) for each in (self.NOFOLLOW, self.CORPUS_CHECK)], [1, 1])
        name, change, kept, _, _ = self.LINKED[3]
        for removed, expect_kept in (
            (((self.NOFOLLOW, "NOFOLLOW = 0"), (self.CORPUS_CHECK, "if False:")), False),
            (((self.NOFOLLOW, "NOFOLLOW = 0"),), True),
            (((self.CORPUS_CHECK, "if False:"),), True),
        ):
            mutated = block
            for old, replacement in removed:
                mutated = mutated.replace(old, replacement)
            with self.subTest(removed=[old for old, _ in removed]), tempfile.TemporaryDirectory(
                prefix="base-placement-checkpoint-", dir=TEMP_PARENT
            ) as directory:
                _, _, _, corpus = self.place(Path(directory), mutated, after_fetch={"release-r": change})
                self.assertEqual((corpus / kept).exists(), expect_kept)

    def run_removal(self, directory: Path, source: str, *, swap_parent: str | None = None):
        """Run the workflow's record/restore code directly. swap_parent names a
        directory that is replaced by a link to an outside directory at the
        moment the removal (not the checks before it) opens it."""
        corpus = directory / "axiom-corpus"
        (corpus / "releases").mkdir(parents=True)
        (corpus / "data/corpus/provisions").mkdir(parents=True)
        (corpus / "releases/inventory.json").write_text("{}")
        (corpus / "data/corpus/provisions/release-a.jsonl").write_text("a")
        listed = directory / "before.json"
        harness = directory / "harness.py"
        harness.write_text(textwrap.dedent("""\
            import os, sys
            source, corpus, listed, swap = sys.argv[1:5]
            def run(mode, out=None):
                sys.argv = ["-c", corpus, mode, listed]
                stdout = sys.stdout
                if out:
                    sys.stdout = open(out, "w")
                try:
                    exec(compile(open(source).read(), "removal", "exec"), {"__name__": "__main__"})
                except SystemExit as exit:
                    return exit.code
                finally:
                    if out:
                        sys.stdout.close()
                        sys.stdout = stdout
            assert run("record", listed) == 0
            os.makedirs(os.path.join(corpus, "data/corpus/provisions/new"))
            open(os.path.join(corpus, "data/corpus/provisions/new/part.jsonl"), "w").write("new")
            outside = os.path.join(os.path.dirname(corpus), "outside")
            os.makedirs(os.path.join(outside, "new"))
            open(os.path.join(outside, "new/part.jsonl"), "w").write("keep")
            real_open = os.open
            def swapping_open(name, flags, *args, dir_fd=None, **kwargs):
                if swap and name == swap and sys._getframe(2).f_code.co_name == "<module>":
                    os.rename(name, swap + ".moved", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                    os.symlink(outside, name, dir_fd=dir_fd)
                return real_open(name, flags, *args, dir_fd=dir_fd, **kwargs)
            os.open = swapping_open
            code = run("restore")
            print("exit", code)
            print("outside", os.path.exists(os.path.join(outside, "new/part.jsonl")))
            """))
        code = directory / "removal.py"
        code.write_text(source)
        return subprocess.run([sys.executable, "-I", str(harness), str(code), str(corpus), str(listed), swap_parent or ""],
                              capture_output=True, text=True)

    def test_a_directory_swapped_for_a_link_during_the_removal_is_not_followed(self):
        # The checks pass; then, as the removal opens data/corpus/provisions,
        # it becomes a link to an outside directory with the same entry names.
        source = self.removal_source(self.block())
        with tempfile.TemporaryDirectory(prefix="base-placement-removal-", dir=TEMP_PARENT) as directory:
            result = self.run_removal(Path(directory), source, swap_parent="provisions")
            self.assertIn("Carry earlier releases: not a plain directory: provisions", result.stderr)
            self.assertIn("outside True", result.stdout, result.stderr)
        # Known-bad: path-based opening follows the swapped link and removes
        # the outside file.
        with tempfile.TemporaryDirectory(prefix="base-placement-removal-", dir=TEMP_PARENT) as directory:
            result = self.run_removal(Path(directory), source.replace(self.NOFOLLOW, "NOFOLLOW = 0"),
                                      swap_parent="provisions")
            self.assertIn("outside False", result.stdout, result.stderr)
        # Without a swap the same code removes exactly the new entries.
        with tempfile.TemporaryDirectory(prefix="base-placement-removal-", dir=TEMP_PARENT) as directory:
            result = self.run_removal(Path(directory), source)
            self.assertIn("exit 0", result.stdout, result.stderr)
            corpus = Path(directory) / "axiom-corpus"
            self.assertFalse((corpus / "data/corpus/provisions/new").exists())
            self.assertTrue((corpus / "data/corpus/provisions/release-a.jsonl").exists())
            self.assertTrue((corpus / "releases/inventory.json").exists())

    def test_the_removal_refuses_a_list_that_is_empty_or_not_readable(self):
        # An emptied list must not read as "every entry is new". Every check
        # runs before the first removal, so nothing is removed.
        function = "earlier_entries() {\n" + self.block().split("earlier_entries() {\n", 1)[1].split("\n  }\n", 1)[0] + "\n  }\n"
        self.assertIn("earlier_entries restore", self.block())
        def run(directory, *commands):
            shim = Path(directory) / "bin"
            shim.mkdir(exist_ok=True)
            if not (shim / "python").exists():
                (shim / "python").symlink_to(sys.executable)
            script = f"base_dependencies={shlex.quote(directory)}\n{function}" + "\n".join(commands) + "\n"
            return subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                                  env={**os.environ, "PATH": f"{shim}:{os.environ['PATH']}"})
        def corpus_in(directory, files=True):
            corpus = Path(directory) / "axiom-corpus"
            (corpus / "releases").mkdir(parents=True)
            (corpus / "data/corpus/provisions").mkdir(parents=True)
            if files:
                (corpus / "releases/inventory.json").write_text("{}")
                (corpus / "data/corpus/provisions/release-a.jsonl").write_text("a")
            return corpus
        for name, content, refusal in (
            ("empty file", "", "not readable"), ("not JSON", "x", "not readable"),
            ("old list form", '["releases"]', "not readable"), ("no entries", "{}", "not readable"),
            ("empty entries, real corpus", '{"corpus": IDENTITY, "entries": []}', "not readable"),
            ("not names", '{"corpus": [0, 0], "entries": [1]}', "not readable"),
            ("missing", None, "not readable"),
            ("another corpus", '{"corpus": [0, 0], "entries": ["releases/inventory.json"]}',
             "the corpus is not the directory recorded before the placement"),
        ):
            with self.subTest(list=name), tempfile.TemporaryDirectory(
                prefix="base-placement-checkpoint-", dir=TEMP_PARENT
            ) as directory:
                corpus = corpus_in(directory)
                (corpus / "data/corpus/provisions/new.jsonl").write_text("new")
                listed = Path(directory) / "before.json"
                if content is not None:
                    status = os.stat(corpus)
                    listed.write_text(content.replace("IDENTITY", json.dumps([status.st_dev, status.st_ino])))
                result = run(directory, f"earlier_entries restore {shlex.quote(str(listed))}")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Carry earlier releases: ", result.stderr)
                self.assertIn(refusal, result.stderr)
                for kept in ("releases/inventory.json", "data/corpus/provisions/release-a.jsonl",
                             "data/corpus/provisions/new.jsonl"):
                    self.assertTrue((corpus / kept).exists(), kept)
        # record refuses a corpus without entries: that list could only mean
        # "remove everything" later.
        with tempfile.TemporaryDirectory(prefix="base-placement-checkpoint-", dir=TEMP_PARENT) as directory:
            corpus = corpus_in(directory, files=False)
            (corpus / "data/corpus/provisions").rmdir()
            result = run(directory, "earlier_entries record")
            self.assertEqual(result.returncode, 1)
            self.assertIn("Carry earlier releases: no entry to record", result.stderr)
        # An error during the removal (here a directory without write
        # permission) stops it part way with the step's message.
        with tempfile.TemporaryDirectory(prefix="base-placement-checkpoint-", dir=TEMP_PARENT) as directory:
            corpus = corpus_in(directory)
            listed = Path(directory) / "before.json"
            locked = corpus / "data/corpus/locked"
            try:
                result = run(directory, f"earlier_entries record > {shlex.quote(str(listed))} || exit 9",
                             f"mkdir {shlex.quote(str(locked))} && printf new > {shlex.quote(str(locked / 'f'))}",
                             f"chmod 500 {shlex.quote(str(locked))}",
                             f"earlier_entries restore {shlex.quote(str(listed))}")
            finally:
                locked.chmod(0o700)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Carry earlier releases: the removal stopped part way at data/corpus/locked/f", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
        # The good round trip removes only what is new.
        with tempfile.TemporaryDirectory(prefix="base-placement-checkpoint-", dir=TEMP_PARENT) as directory:
            corpus = corpus_in(directory)
            listed = Path(directory) / "before.json"
            result = run(directory, f"earlier_entries record > {shlex.quote(str(listed))} || exit 9",
                         f"printf new > {shlex.quote(str(corpus / 'data/corpus/new.jsonl'))}",
                         f"earlier_entries restore {shlex.quote(str(listed))}")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((corpus / "data/corpus/new.jsonl").exists())
            self.assertTrue((corpus / "releases/inventory.json").exists())

    def test_without_the_removal_a_failed_release_stops_the_later_releases(self):
        # Known-bad: the loop without the removal (the first form of this
        # change) leaves the failed release's file as drift to release-q.
        block = self.block()
        removal = block.split('if [ "$earlier_recorded" = true ] && ', 1)[1].split("; then", 1)[0]
        self.assertIn("earlier_entries restore", removal)
        with tempfile.TemporaryDirectory(prefix="base-placement-checkpoint-", dir=TEMP_PARENT) as directory:
            result, verified, calls, _ = self.place(Path(directory), block.replace(removal, "false", 1),
                                                    after_fetch={"release-r": "exit 2"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls, ["release-a", "release-r"])
            self.assertIn("provisions of release-q not placed", result.stdout)
            self.assertNotEqual(verified.returncode, 0)


if __name__ == "__main__":
    unittest.main()
