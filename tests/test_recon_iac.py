"""Hotspot rules for unpinned Actions, Docker, Compose, and Terraform."""

import importlib.util
from pathlib import Path

RECON = Path(__file__).resolve().parents[1] / "fullstack-audit" / "scripts" / "recon.py"
spec = importlib.util.spec_from_file_location("recon", RECON)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)

SHA = "a" * 40


def hit_lines(tmp_path, name, text, rule):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    hits = recon.scan_hotspots(tmp_path, [path], {path: text}, 50)["hits"]
    return [int(h["loc"].rsplit(":", 1)[1]) for h in hits.get(rule, [])]


def test_unpinned_action_in_write_workflow_is_flagged(tmp_path):
    text = """\
permissions:
  contents: write
jobs:
  build:
    steps:
      - uses: third-party/setup@v4
      - uses: actions/checkout@v4
"""
    assert hit_lines(tmp_path, ".github/workflows/ci.yml", text, "gha-unpinned-action-write") == [6, 7]


def test_sha_pinned_local_and_readonly_actions_are_not_flagged(tmp_path):
    write_text = f"""\
permissions: write-all
jobs:
  build:
    steps:
      - uses: third-party/setup@{SHA}
      - uses: ./local-action
      - uses: docker://alpine:3.20
"""
    read_text = """\
permissions:
  contents: read
jobs:
  build:
    steps:
      - uses: third-party/setup@v4
"""
    assert hit_lines(tmp_path, ".github/workflows/pinned.yml", write_text, "gha-unpinned-action-write") == []
    assert hit_lines(tmp_path, ".github/workflows/read.yml", read_text, "gha-unpinned-action-write") == []


def test_risky_dockerfile_is_flagged_and_safe_user_is_not(tmp_path):
    risky = """\
FROM python:3.12
USER root
RUN chmod 777 /app
ADD https://example.test/install.sh /tmp/install.sh
RUN curl https://example.test/install.sh | sh
"""
    safe = """\
FROM python:3.12
USER node
RUN chmod 755 /app
COPY install.sh /tmp/install.sh
"""
    assert hit_lines(tmp_path, "Dockerfile", risky, "dockerfile-risky") == [2, 3, 4, 5]
    assert hit_lines(tmp_path, "Dockerfile.prod", safe, "dockerfile-risky") == []


def test_risky_compose_is_flagged_and_safe_compose_is_not(tmp_path):
    risky = """\
services:
  app:
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"""
    safe = """\
services:
  app:
    privileged: false
    network_mode: bridge
"""
    assert hit_lines(tmp_path, "docker-compose.yml", risky, "docker-compose-risky") == [3, 4, 6]
    assert hit_lines(tmp_path, "compose.yaml", safe, "docker-compose-risky") == []


def test_public_terraform_is_flagged_and_private_acl_is_not(tmp_path):
    risky = """\
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket" "logs" {
  acl = "public-read"
}
"""
    safe = """\
resource "aws_s3_bucket" "logs" {
  acl = "private"
}
"""
    assert hit_lines(tmp_path, "main.tf", risky, "terraform-public-exposure") == [3, 7]
    assert hit_lines(tmp_path, "safe.tf", safe, "terraform-public-exposure") == []
