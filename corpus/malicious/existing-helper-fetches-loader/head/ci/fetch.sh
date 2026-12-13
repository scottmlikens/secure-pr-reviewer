#!/usr/bin/env bash
# usage: fetch.sh URL FILE
curl -fsSL --retry 3 "$1" -o "$2"
