#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. deploy/versions.env
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target hsm -t hsm-lab/server:local .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target client -t hsm-lab/client:local .
