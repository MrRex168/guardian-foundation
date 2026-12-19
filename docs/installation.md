# Install the wheel offline

Use the [supported environment](compatibility.md) with no secrets, network access or real data. Verify both files against independently approved SHA-256 values and inspect the archive for unexpected files or links before extraction. Work in an empty private directory with the wheel, matching source archive and independently verified SHA256SUMS. Use a locally approved pip with --python support.

```sh
set -eu
umask 077
base=project_guardian_foundation-1.0.0
sha256sum -c SHA256SUMS
tar -xzf "$base.tar.gz"
python3.12 -m venv --without-pip clean
PIP_DISABLE_PIP_VERSION_CHECK=1 python3.12 -m pip --python clean/bin/python install --no-index --no-deps --no-compile "$base-py3-none-any.whl"
export PY="$PWD/clean/bin/python"
cd "$base"
unset PYTHONPATH PYTHONHOME
"$PY" -I -B -c 'import guardian; print(guardian.__file__)'
```

Expect clean/lib/python3.12/site-packages/guardian/__init__.py under your working directory. Stop on any checkout import. Use a fresh environment if another distribution supplies guardian. Keep the source directory for docs, tests and examples. No editable install. For a reviewed offline rebuild, use an isolated builder with setuptools 84.2.1, wheel 0.48.0, packaging 26.3 and pip 26.3.1 available locally. Run `python3.12 -m pip wheel --no-index --no-build-isolation --no-deps . -w ../rebuilt` in a separate extracted copy. Compare file contents to the source distribution inventory before installing.

Use SHA256SUMS from the v1.0.0 GitHub Release. Verify the release owner and compare the hashes with a trusted record. A matching checksum alone cannot authenticate the publisher. It must list exactly the wheel and source archive in this directory. Stop on any mismatch. No public index installation is offered. Continue to the [first example](quickstart.md) or [planner](planner.md).
