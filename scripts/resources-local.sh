#!/bin/sh
set -eu
exec "$(dirname "$0")/labctl" resources "$@"
