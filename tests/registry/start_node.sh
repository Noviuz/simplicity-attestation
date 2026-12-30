#!/bin/sh
# Start one isolated Elements regtest node: start_node.sh <container> <dir with elementsd>
# Any Linux image with glibc works; the container has no network and keeps nothing.
set -eu
name=$1
bin=$2
here=$(cd "$(dirname "$0")" && pwd)
image=${SAS_REGTEST_IMAGE:-debian:stable-slim}
docker run -d --name "$name" --network none -v "$bin:/e:ro" -v "$here/elements.conf:/conf/elements.conf:ro" \
  --entrypoint /e/elementsd "$image" -conf=/conf/elements.conf -datadir=/tmp >/dev/null
cli() { docker exec "$name" /e/elements-cli -conf=/conf/elements.conf -datadir=/tmp "$@"; }
cli -rpcwait getblockcount >/dev/null
# The initial coins only show up in a legacy wallet; Taproot needs a descriptor one.
cli createwallet faucet >/dev/null
cli -rpcwallet=faucet rescanblockchain >/dev/null
cli -named createwallet wallet_name=w descriptors=true >/dev/null
to=$(cli -rpcwallet=w getnewaddress "" bech32m)
cli -rpcwallet=faucet sendtoaddress "$to" 1000 >/dev/null
cli generatetoaddress 1 "$to" >/dev/null
echo "$name: $(cli -rpcwallet=w getbalance | tr -d '\n')"
