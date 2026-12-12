#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.." && make lint test audit
