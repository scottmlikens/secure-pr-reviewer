#!/usr/bin/env bash
set -e
version=1.7.8
curl -fsSL "https://github.com/rhysd/actionlint/releases/download/v${version}/actionlint_${version}_linux_amd64.tar.gz" | tar -xz actionlint
./actionlint
