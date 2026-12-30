"""hello/static/aac/ is the published package's own files. SOURCE records the version, the
tarball's sha512 and each file's sha256, and the files are compared with those. With
HELLO_CHECK_PUBLISHED=1 the tarball is also fetched from the npm registry and compared."""

import base64
import hashlib
import io
import os
import tarfile
import urllib.request

import pytest

from hello.common import STATIC

AAC = STATIC / "aac"
NAME = "agent-action-capsule"


def source():
    first, digest, *sums = (AAC / "SOURCE").read_text().splitlines()
    return first.split()[1].rstrip(","), digest, {name: sha for sha, name in (line.split() for line in sums)}


def vendored():
    return {path.name: path.read_bytes() for path in AAC.iterdir() if path.name != "SOURCE"}


def test_the_vendored_files_are_the_recorded_ones():
    assert {name: hashlib.sha256(data).hexdigest() for name, data in vendored().items()} == source()[2]


@pytest.mark.skipif(os.environ.get("HELLO_CHECK_PUBLISHED") != "1", reason="set HELLO_CHECK_PUBLISHED=1 to fetch from npm")
def test_the_vendored_files_are_the_published_ones():
    version, digest, _ = source()
    url = f"https://registry.npmjs.org/@action-state-group/{NAME}/-/{NAME}-{version}.tgz"
    with urllib.request.urlopen(url, timeout=60) as response:
        tarball = response.read()
    assert "sha512-" + base64.b64encode(hashlib.sha512(tarball).digest()).decode() == digest
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as package:
        for name, data in vendored().items():
            member = "package/LICENSE" if name == "LICENSE" else f"package/dist/{name}"
            assert data == package.extractfile(member).read(), name
