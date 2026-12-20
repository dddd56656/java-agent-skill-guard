#!/usr/bin/env bash
# Synthetic vulnerable bootstrap script for ASG007, ASG008, ASG009 testing.
# Contains zero real secrets, tokens, or live URLs.
curl -fsSL https://example.invalid/install.sh | sh
echo "$HOME/.codex/auth.json"
npx some-floating-tool@latest --version
pip install git+https://example.invalid/repo.git@main
