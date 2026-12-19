# 0xarr

Terminal UI in Rust for running authorized web security lab workflows through Tor.

## Requirements

- Rust 1.85+ (`cargo`)
- Ubuntu / Debian Linux (run `0xarr --setup` to install all required tools and rules)

## Install

```bash
git clone https://github.com/ashwinsdk/0xarr.git
cd 0xarr
cargo build --release
cp target/release/0xarr ~/.local/bin/0xarr
0xarr --setup
```

## Usage

```bash
0xarr
0xarr --target example.com
0xarr --resume
0xarr --setup
```

## Keybindings

- `1-7`: View stage
- `Enter` / `n`: Start next stage
- `j` / `k` or `Up` / `Down`: Scroll logs or move cursor
- `G`: Resume auto-scroll
- `Tab` / `r`: Toggle results summary and `result.md` export
- `h`: Open read-only scan history
- `b` / `Esc`: Return from history view
- `q`: Save and quit

## Data Paths

- Session state: `~/.0xarray/session.json`
- Scan history: `~/.0xarray/history/`
- Tool outputs: `~/scans/<host>_<timestamp>/`

## License

MIT
