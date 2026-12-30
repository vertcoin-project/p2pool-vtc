# p2pool Vertcoin (VTC) — Python 3 / PyPy 3

Python 3 / PyPy 3 port of the P2Pool Vertcoin share-chain mining pool, with Verthash proof-of-work support via a ctypes shared library, the c2pool dashboard/API compatibility layer, and our production bug fixes.

This branch is based on the `vertcoin-project/p2pool-vtc` repository and brings the changes we run in production: the Python 3/PyPy 3 port, native Verthash hashing without copying the 1.28 GiB lookup table on every hash, updated mining/stratum behaviour, the c2pool web dashboard and a clean public bootstrap list.

Runtime data (`data/`), node wallets, RPC credentials and deployment-specific configuration are not included.

## Network profile

| Network | `--net` | Share-chain P2P | Stratum / web | Share chain |
|---|---|---:|---:|---|
| Vertcoin mainnet | `vertcoin` | 9346 | 9171 | v35 |

Vertcoin profile details:

- Parent chain: Vertcoin Core 23.2 (P2P protocol 70016, taproot active, `MIN_BLOCK_VERSION = 0x20000004`).
- PoW: **Verthash**; the profile uses `alt_pow.hash_verthash()` with the 1.28 GiB `verthash.dat` lookup table (SHA-256 `a55531e843cd56b010114aaf6325b0d529ecf88f8ad47639b6ededafd721aa48`).
- Share chain v35 (`GENESIS_SHARE_VERSION = 35`, protocol 3501), `SHARE_PERIOD = 30`, `SPREAD = 12`, and the legacy-compatible Vertcoin donation script (`DONATION_SCRIPT` in `p2pool/networks/vertcoin.py`).
- Bootstrap nodes: `p2p-spb.xyz`, `ekb.p2p-spb.xyz`, `usa.p2p-spb.xyz`, `rov.p2p-spb.xyz`.

## Requirements

- Linux x86_64 with a glibc-compatible userspace (the bundled `p2pool/bitcoin/algo_hashes/libverthash.so` is an x86_64 shared library).
- **Python 3.10+**, with **PyPy 3.10** recommended (tested with PyPy 3.10 and CPython 3.10+).
- A fully synced **Vertcoin Core 23.2.x** daemon (`vertcoind`), with RPC enabled.
- The Verthash lookup table `~/.vertcoin/verthash.dat` (about 1.28 GiB), generated/downloaded by `vertcoind` on first start. The pool verifies its SHA-256 before using it.

### Install Python dependencies

```bash
sudo apt-get update
sudo apt-get install -y git build-essential libssl-dev pkg-config python3 python3-venv
# Install PyPy 3.10 (or use a distribution package that is Python 3.10+)
pypy3 -m ensurepip
pypy3 -m pip install --upgrade pip
pypy3 -m pip install -r requirements.txt
```

The repository ships the compiled `p2pool/bitcoin/algo_hashes/libverthash.so` library used through `ctypes`; no Python extension build is needed for the bundled x86_64 platform. On another architecture/libc, build a matching shared library exporting `verthash_hash(const void *data, size_t datalen, const char *header, size_t headerlen, void *out32)` and place it at `p2pool/bitcoin/algo_hashes/libverthash.so`.

Optional: set `VERTHASH_DAT=/path/to/verthash.dat` to use a lookup table outside `~/.vertcoin/`.

## Vertcoin Core daemon configuration

`~/.vertcoin/vertcoin.conf` (or a path passed via `--bitcoind-config-path`):

```ini
server=1
rpcuser=vtcrpc
rpcpassword=change-this-to-a-long-random-password
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcport=5888
port=5889
```

Start the daemon and wait for full sync. The first start creates `~/.vertcoin/verthash.dat` (1.28 GiB); wait until it is complete before mining:

```bash
vertcoind -daemon -datadir="$HOME/.vertcoin"
vertcoin-cli -datadir="$HOME/.vertcoin" getblockchaininfo
ls -lh ~/.vertcoin/verthash.dat
```

> Bind RPC to localhost and protect `vertcoin.conf` (`chmod 600`). Do not expose RPC port 5888 publicly.

## Running the pool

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

- Stratum endpoint: `stratum+tcp://YOUR_HOST:9171`
- c2pool web dashboard: `http://YOUR_HOST:9171/static/dashboard.html` (or `/static/`)
- JSON API: `/local_stats`, `/global_stats`, `/stratum_stats`, `/sharechain/{tip,window,delta}`, `/web/currency_info`, `/api/pools`, `/api/node_topology`, `/merged_stats`, `/recent_blocks`, `/best_share`, `/v36_status`, `/version_signaling`, `/node_info`, etc.

The `web-static/` directory contains only the c2pool dashboard interface; the old p2pool static pages are not included. The pool backend implements the JSON endpoints expected by that dashboard.

### Mining

Point a Verthash-capable Vertcoin miner at `stratum+tcp://YOUR_HOST:9171` with username `VyourVertcoinPayoutAddress.worker` and any password. Both legacy `V...` and bech32 `vtc1...` payout addresses are supported; worker suffix is optional.

Stratum features included in this tree:

- `clean_jobs` is true only when the parent block work changes (prevents hashrate drops with ASICs on frequent share updates);
- vardiff changes only on accepted shares;
- idle downshift with a floor for small/idle miners;
- `mining.suggest_difficulty` honours lower-difficulty hints only;
- keepalive `mining.notify` with fresh job id;
- integer difficulty formatting for embedded/ASIC firmware.

### Explicit RPC credentials (optional)

If `--bitcoind-config-path` is not used, pass the daemon connection and credentials:

```bash
pypy3 run_p2pool.py --net vertcoin -a VyourVertcoinPayoutAddress \
  --bitcoind-address 127.0.0.1 --bitcoind-rpc-port 5888 --bitcoind-p2p-port 5889 \
  --p2pool-port 9346 --worker-port 0.0.0.0:9171 --datadir /var/lib/p2pool-vtc \
  vtcrpc 'change-me'
```

The RPC username and password are the final two positional arguments.

## Running as a service

Minimal `systemd` unit:

```ini
[Unit]
Description=P2Pool Vertcoin
After=network-online.target
Wants=network-online.target

[Service]
User=p2pool
Group=p2pool
WorkingDirectory=/opt/p2pool-vtc
ExecStart=/usr/local/bin/pypy3 run_p2pool.py --net vertcoin -a VyourVertcoinPayoutAddress --give-author 0 --fee 1 --no-bugreport --disable-upnp --datadir /var/lib/p2pool-vtc --bitcoind-config-path /home/pool/.vertcoin/vertcoin.conf --p2pool-port 9346 --worker-port 0.0.0.0:9171
Restart=on-failure
RestartSec=10
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now p2pool-vtc
sudo journalctl -u p2pool-vtc -f
```

## Command-line options

Run `pypy3 run_p2pool.py --help` for the full list. Common options:

- `--net vertcoin` — Vertcoin mainnet share-chain profile.
- `-a, --address ADDRESS` — Vertcoin payout address (`V...` or `vtc1...`).
- `--datadir DIR` — share-chain/log directory.
- `--bitcoind-config-path FILE`, `--bitcoind-address HOST`, `--bitcoind-rpc-port PORT`, `--bitcoind-p2p-port PORT` — Vertcoin Core connection.
- `--p2pool-port PORT`, `-n/--p2pool-node ADDR[:PORT]` — share-chain P2P listener/peers.
- `--worker-port [ADDR:]PORT` — Stratum/web listener (default 9171).
- `--web-static DIR` — override the static dashboard directory (defaults to this repository's `web-static`).
- `--fee PERCENT`, `--give-author PERCENT`, `--coinbtext TEXT`.
- `--disable-upnp`, `--disable-broadcaster`, `--no-bugreport`, `--debug`, `--logfile FILE`.

## Layout

- `run_p2pool.py` — entry point.
- `p2pool/` — engine: share-chain protocol, P2P, Stratum, web/API, network profiles and tests.
- `p2pool/networks/vertcoin.py` — Vertcoin share-chain profile (P2P 9346, worker 9171, v35, donation script).
- `p2pool/bitcoin/networks/vertcoin.py` — Vertcoin parent network (Verthash PoW, taproot, protocol 70016).
- `p2pool/bitcoin/alt_pow.py` — altcoin/PoW ctypes wrappers including `hash_verthash`.
- `p2pool/bitcoin/algo_hashes/` — bundled x86_64 PoW shared libraries (including `libverthash.so`).
- `p2pool/web.py`, `p2pool/web_ext.py` — web API, c2pool compatibility endpoints and block history.
- `web-static/` — c2pool dashboard interface.
- `conf/`, `dev/`, `SOAPpy/`, `wstools/`, `nattraverso/` — upstream P2Pool support files.
- `p2pool/test/` — unit tests.

## Tests

```bash
# Core tests that do not need verthash.dat:
pypy3 -m unittest p2pool.test.test_data p2pool.test.test_node p2pool.test.test_p2p

# VTC profile/Verthash tests (the Verthash vector runs when ~/.vertcoin/verthash.dat is readable):
pypy3 -m unittest p2pool.test.test_newcoins p2pool.test.test_algos
```

If `verthash.dat` is outside your home directory, set `VERTHASH_DAT=/path/to/verthash.dat` before running the Verthash tests or the pool. Some legacy upstream tests require historical fixtures or a live daemon.

## Credits

Original P2Pool was created by **forrestv**. Significant contributions and maintenance were made by **veqtrus**, **Robert LeBlanc** and **jtoomim**. Thanks to **frstrtr** for the P2Pool work and for **c2pool**; the c2pool dashboard/API interface and share-format compatibility are used in this repository. Thanks also to the Vertcoin Core developers, the Verthash authors and all upstream P2Pool contributors.

## What is different from the original P2Pool pools

This is a Python 3 / PyPy 3 port of the P2Pool engine configured for Vertcoin, based on the `vertcoin-project/p2pool-vtc` lineage. Main differences from the original Python 2 P2Pool trees:

- **Python 3 / PyPy 3**: the full engine (P2P, Stratum, JSON-RPC, web, tests) was ported to Python 3.10/PyPy 3 with bytes-safe serialization, script/address handling and Twisted 26 compatibility.
- **Verthash without 1.28 GiB copies per hash**: `p2pool/bitcoin/alt_pow.py` loads `~/.vertcoin/verthash.dat` once into a ctypes buffer, verifies the consensus SHA-256, and passes a raw pointer to the bundled `libverthash.so`. This avoids the huge CPython/PyPy `bytes` conversion that made block/share verification unusably slow.
- **Vertcoin profile**: Vertcoin Core 23.2 parent rules (taproot, protocol 70016, minimum block version `0x20000004`), share-chain v35 parameters (P2P 9346, worker 9171, period 30 s, spread 12) and the Vertcoin donation script used by the existing share chain.
- **c2pool-compatible web/API**: c2pool dashboard in `web-static`; compatibility endpoints (`/api/pools`, `/api/node_topology`, `/sharechain/*`, `/merged_stats`, `/web/currency_info`, `/v36_status`, `/best_share`, `/node_info`, etc.), low-height stats fallback and the `miner` field in `/recent_blocks`.
- **Stratum/ASIC improvements**: `clean_jobs` only on parent-work changes, accepted-only vardiff, idle downshift with floor, lower-only `suggest_difficulty`, keepalive job refresh and integer difficulty formatting.
- **Daemon/protocol fixes**: Pruned-node and newer Core RPC compatibility, address validation for `V...`/`vtc1...`, protocol/version checks, and fixes for legacy share chains.
- **Public bootstraps**: includes our four public nodes (`p2p-spb.xyz`, `ekb.p2p-spb.xyz`, `usa.p2p-spb.xyz`, `rov.p2p-spb.xyz`).

## License

The original P2Pool code is distributed under the GNU General Public License v3 (see `COPYING`). The Python 3/PyPy port, Verthash ctypes support and c2pool-compatible API additions follow the same license.
