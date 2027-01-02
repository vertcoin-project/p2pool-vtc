# P2Pool for Vertcoin (VTC) — Python 3 / PyPy 3

This is a Python 3 / PyPy 3 port of `vertcoin-project/p2pool-vtc`, based on the
current upstream `master` branch. It implements the Vertcoin share chain (v35),
Verthash proof of work, Vertcoin Core 23.2 parent-network RPC/GBT rules and the
classic P2Pool web interface.

The tree is Vertcoin-only: no Litecoin, Dogecoin, DigiByte, eCash, Dash or other
coin profiles, no MWEB support, no merged-mining/auxpow worker code and no
external `mm-adapter`.

## Network profile

| Network | `--net` | Share-chain P2P | Stratum / web | Share chain |
|---|---|---:|---:|---|
| Vertcoin mainnet | `vertcoin` | 9346 | 9171 | v35 |

Parameters verified against the live Vertcoin share chain and Vertcoin Core:

- Parent chain: Vertcoin Core 23.2, P2P protocol 70016, P2P port 5889, RPC port
  5888, address versions `V…` = 71 / P2SH = 5, bech32 HRP `vtc`.
- Required soft forks: `bip34`, `bip66`, `bip65`, `csv`, `segwit`, `taproot`;
  GBT rules `['segwit', 'taproot']`.
- PoW: Verthash using the 1.28 GiB `verthash.dat` lookup table, SHA-256
  `a55531e843cd56b010114aaf6325b0d529ecf88f8ad47639b6ededafd721aa48`.
  The table is loaded once into a ctypes buffer and passed by pointer to the
  bundled `p2pool/bitcoin/libverthash.so`, avoiding a 1.28 GiB copy on every
  hash check.
- Share chain: v35, P2P protocol 3501, `SHARE_PERIOD = 30`,
  `CHAIN_LENGTH = 2880`, `TARGET_LOOKBEHIND = 100`, `SPREAD = 12`,
  `MIN_TARGET = 0`, `MAX_TARGET = 2**256//2**20 - 1`, share identifier
  `4b62545b1a631a5c`, prefix `1c0c1c71cc197bc1`.
- Donation script: `DONATION_SCRIPT` in `p2pool/networks/vertcoin.py` (matches
  the live Vertcoin share chain).
- Bootstrap nodes: `p2p-spb.xyz`, `ekb.p2p-spb.xyz`, `usa.p2p-spb.xyz`,
  `rov.p2p-spb.xyz`.

## Requirements

- Linux x86_64 with glibc (the bundled `libverthash.so` is an x86_64 shared
  library).
- Python 3.10+ (PyPy 3.10 recommended; CPython 3.10+ also works).
- A fully synced Vertcoin Core 23.2.x daemon (`vertcoind`) with RPC enabled.
- `~/.vertcoin/verthash.dat` (about 1.28 GiB), or set `VERTHASH_DAT` to its path.

```bash
pypy3 -m pip install -r requirements.txt
```

The bundled `p2pool/bitcoin/libverthash.so` exports:

```c
void verthash_hash(const void *data, size_t datalen,
                   const char *header, size_t headerlen, void *out32);
```

On a different architecture/libc build a matching shared library at that path.

### Bundled `libverthash.so` provenance

`p2pool/bitcoin/libverthash.so` is built from the upstream
[`metalicjames/verthash-pospace`](https://github.com/metalicjames/verthash-pospace)
repository at commit `a740e39102c3cd106d7c6f6b7b24c38bdaa0859f`
(`Python bindings (#14)`), with the `tiny_sha3` submodule at
`dcbb3192047c2a721f5f851db591871d428036a9`:

```bash
git clone https://github.com/metalicjames/verthash-pospace
cd verthash-pospace
git checkout a740e39102c3cd106d7c6f6b7b24c38bdaa0859f
git submodule update --init
gcc -O2 -fPIC -shared h2.c tiny_sha3/sha3.c -o libverthash.so
```

The checked-in file is the x86_64 Linux ELF built with GCC 13.3.0
(Ubuntu 24.04); its SHA-256 is
`e09813c5b3bfe959804491c16da2b0eb74cf584ef16a3269b8eda9eb0c89aff0`.
On a different architecture, rebuild it with the same command; `verthash.py`
loads it from `p2pool/bitcoin/libverthash.so` and calls `verthash_hash`.

## Vertcoin Core configuration

`~/.vertcoin/vertcoin.conf`:

```ini
server=1
rpcuser=vtcrpc
rpcpassword=change-this-to-a-long-random-password
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcport=5888
port=5889
```

Wait for full chain sync and for `verthash.dat` creation on first start:

```bash
vertcoind -daemon -datadir="$HOME/.vertcoin"
vertcoin-cli -datadir="$HOME/.vertcoin" getblockchaininfo
```

## Running

```bash
pypy3 run_p2pool.py \
  --net vertcoin \
  -a VyourVertcoinPayoutAddress \
  --give-author 0 \
  --fee 1 \
  --no-bugreport \
  --disable-upnp \
  --datadir /var/lib/p2pool-vtc \
  --bitcoind-config-path "$HOME/.vertcoin/vertcoin.conf" \
  --p2pool-port 9346 \
  --worker-port 0.0.0.0:9171
```

- Stratum: `stratum+tcp://YOUR_HOST:9171`
- Classic web UI / JSON stats: `http://YOUR_HOST:9171/static/`

Point a Verthash Vertcoin miner at Stratum with username
`VyourVertcoinPayoutAddress.worker` (or `vtc1…`) and any password. Both legacy
`V…` and bech32 `vtc1…` payout addresses are supported; the worker suffix is
optional.

## Reliability and Stratum changes over the old Python 2 P2Pool

- **Python 3 / PyPy 3 port**: full engine port (P2P, Stratum, JSON-RPC,
  share-chain, web, tests), bytes-safe serialization, Twisted 26 compatibility.
- **Verthash performance**: table loaded once into a ctypes buffer and checked
  against the consensus SHA-256; raw pointer passed to `libverthash.so`.
- **Low-latency work generation**: modern `getblocktemplate` transaction dicts
  are kept raw, transaction hashes are cached in a rolling 30-minute `txidcache`,
  and parsed template/transaction maps are cached per work template
  (`_template_cache` in `work.py`).
- **Block submission resilience**: found blocks are serialized and spooled to
  `~/.p2pool-pending-blocks/` (or `P2POOL_PENDING_BLOCK_DIR`); if the coin
  daemon is restarting/reindexing, RPC submission retries every 10 seconds
  until the daemon responds instead of giving up after 11 attempts.
- **JSON-RPC timeout**: `HTTPProxy` keeps the 5 s connect timeout and applies a
  30 s total timeout to every request, so a daemon that accepts a connection
  but never replies cannot stall the work loop indefinitely.
- **Share-chain fixes**: first `TARGET_LOOKBEHIND` shares use `net.MAX_TARGET`
  (core P2Pool rule); invalid miner payout addresses are rejected at
  authorize/login instead of falling back to the node owner's address; a valid
  address miner submitting a separate worker name in `mining.submit` is not
  rejected on that name.
- **Stratum/ASIC improvements**: `clean_jobs` only on parent-work change,
  accepted-only vardiff, idle downshift with floor, lower-only
  `mining.suggest_difficulty`, keepalive `mining.notify` with fresh job id, and
  integer difficulty formatting.
- **Strict payout validation**: payout address is validated by building its
  script; legacy `V…`, P2SH and bech32 `vtc1…` addresses are supported on the
  v35 share chain.

## Layout

- `run_p2pool.py` — entry point.
- `p2pool/networks/vertcoin.py` — Vertcoin share-chain profile.
- `p2pool/bitcoin/networks/vertcoin.py` — Vertcoin parent network (Verthash).
- `p2pool/bitcoin/verthash.py` + `p2pool/bitcoin/libverthash.so` — Verthash
  hashing and lookup-table loader.
- `p2pool/bitcoin/` — transaction/script/address/P2P/stratum primitives used by
  the Vertcoin engine.
- `p2pool/data.py`, `p2pool/node.py`, `p2pool/p2p.py`, `p2pool/work.py`,
  `p2pool/main.py`, `p2pool/web.py` — share-chain engine and pool server.
- `p2pool/util/` — utilities (JSON-RPC, spool, deferred helpers, merkle/math,
  segwit address codec, ...).
- `web-static/` — classic P2Pool web interface.
- `p2pool/test/test_vertcoin.py` — Vertcoin profile, address, Verthash,
  share v35, bootstrap-target and block-spool tests.

## Tests

```bash
pypy3 -m unittest p2pool.test.test_vertcoin -v
```

The Verthash vector test runs when `verthash.dat` is readable (otherwise it is
skipped). The share/address/bootstrap tests do not need a running daemon.

## Credits

Original P2Pool by Forrest Voight and contributors. Vertcoin P2Pool maintained
by the Vertcoin project (`vertcoin-project/p2pool-vtc`); Verthash by the
Verthash authors and Vertcoin developers.

## License

GNU General Public License v3 — see `COPYING`.
