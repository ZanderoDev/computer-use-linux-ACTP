---
name: hermes-setup
description: "Hermes agent setup for the computer-use-linux MCP server in ACTP-only or Hybrid ACTP mode."
---

# Hermes Setup (ACTP)

Configure `computer-use-linux` as a **2-primitive ACTP MCP server** (`actp_find` + `actp_run`) so Hermes avoids loading 20+ raw desktop schemas and executes multi-step `ACTP-IR` desktop plans in a single turn.

## Recommended: ACTP-Only Mode (`COMPUTER_USE_LINUX_ACTP_ONLY=1`)

Add the server in your Hermes config (`~/.hermes/config.yaml` or via `hermes mcp add`):

```yaml
mcp_servers:
  computer-use-linux:
    command: /path/to/computer-use-linux
    args: ["mcp"]
    env:
      COMPUTER_USE_LINUX_ACTP_ONLY: "1"
    enabled: true
```

If `computer-use-linux` is on `PATH`, you can set `command: computer-use-linux`.

Restart Hermes after updating the MCP config, then test with:

```bash
hermes mcp test computer-use-linux
```

Hermes prefixes MCP tools with `mcp_<server>_<tool>`. In ACTP-only mode, only two tools are exposed:

| MCP tool | Hermes tool name | Purpose |
| --- | --- | --- |
| `actp_find` | `mcp_computer_use_linux_actp_find` | Semantic `ACTP-SGIE` discovery over `desktop.*` tools (`catalog`, `compact`, `full`) |
| `actp_run` | `mcp_computer_use_linux_actp_run` | Execute total-functional `ACTP-IR` plans against `desktop.*` tools |

## Optional: Hybrid Mode

To expose both `actp_find`/`actp_run` and the standard individual MCP desktop tools, replace `COMPUTER_USE_LINUX_ACTP_ONLY: "1"` with:

```yaml
    env:
      COMPUTER_USE_LINUX_ENABLE_ACTP: "1"
```

## Quick `ACTP-IR` Plan Examples for Hermes

- **List open windows (single-call implicit return):**
  ```text
  desktop.list_windows()
  ```
- **Launch a GUI app directly:**
  ```text
  desktop.launch_app(app="dolphin")
  ```
- **Find a window by title and focus it in one turn:**
  ```text
  w = desktop.list_windows()
  win = get(w, "windows") | filter(regex(title, "Firefox")) | first()
  wid = get(win, "window_id")
  return desktop.activate_window(window_id=wid, include_tree=true)
  ```
- **Observe app state and click a button with post-action screenshot:**
  ```text
  s = desktop.get_app_state(app_id="dolphin", interactive_only=true)
  sid = get(s, "snapshot_id")
  return desktop.click(role="button", name="New Folder", snapshot_id=sid, screenshot_after=true)
  ```
- **Keyboard shortcuts & typing:**
  ```text
  desktop.press_key(key="Ctrl+S")
  ```
  ```text
  desktop.type_text(text="hello world", window_id=12345)
  ```
