#!/usr/bin/env python3
"""Load a local image into every node of a kind cluster.

With Docker's containerd image store, some kind releases fail with
"failed to detect containerd snapshotter" even though the nodes can
import the image; the fallback streams it into each node's containerd
directly, the same way scripts/local-validation.sh does.
"""
import subprocess


def load_image(image, cluster, kind_bin="kind"):
    """Make image available on cluster's nodes. Raises on failure."""
    loaded = subprocess.run(
        [kind_bin, "load", "docker-image", image, "--name", cluster],
        text=True,
        capture_output=True,
    )
    if loaded.returncode == 0:
        return
    print(f"kind load failed ({loaded.stderr.strip()}); importing {image} with ctr")
    nodes = subprocess.run(
        [kind_bin, "get", "nodes", "--name", cluster],
        text=True,
        capture_output=True,
    )
    assert nodes.returncode == 0, f"kind get nodes\nSTDERR:{nodes.stderr}"
    names = [n for n in nodes.stdout.split() if n]
    assert names, f"no nodes in kind cluster {cluster}"
    for node in names:
        saved = subprocess.Popen(["docker", "save", image], stdout=subprocess.PIPE)
        imported = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                node,
                "ctr",
                "--namespace=k8s.io",
                "images",
                "import",
                "--all-platforms",
                "-",
            ],
            stdin=saved.stdout,
            text=True,
            capture_output=True,
        )
        saved.stdout.close()
        assert saved.wait() == 0, f"docker save {image}"
        assert imported.returncode == 0, f"ctr import on {node}\nSTDERR:{imported.stderr}"
