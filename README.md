# 0xarr

Terminal UI in Rust for running authorized web security lab workflows through Tor.

## Requirements

- Rust 1.85+ (`cargo`)
- Linux or macOS terminal
- CLI tools in `PATH`: `tmux`, `proxychains4`, `curl`, `nmap`, `whatweb`, `httpx`, `ffuf`, `nuclei`, `nikto`, `sqlmap`

## Install

```bash
git clone https://github.com/ashwinsdk/0xarr.git
cd 0xarr
cargo build --release
cp target/release/0xarr ~/.local/bin/0xarr
```

## Usage

```bash
0xarr
0xarr --target example.com
0xarr --resume
```

## Keybindings

- `1-7`: View stage
- `Enter` / `n`: Start next stage
- `j` / `k` or `Up` / `Down`: Scroll logs or move cursor
- `G`: Resume auto-scroll
- `Tab` / `r`: Toggle results summary
- `h`: Open read-only scan history
- `b` / `Esc`: Return from history view
- `q`: Save and quit

## Data Paths

- Session state: `~/.0xarray/session.json`
- Scan history: `~/.0xarray/history/`
- Tool outputs: `~/scans/aws-lab/`

## License

MIT
