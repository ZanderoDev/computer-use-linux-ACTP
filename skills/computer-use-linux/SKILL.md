---
name: computer-use-linux
description: "Control a local Linux desktop via the 2-primitive ACTP MCP server (actp_find and actp_run): launch GUI apps, list/focus windows, read AT-SPI accessibility trees, take screenshots, and send clicks, keys, or text."
license: MIT
platforms: [linux]
---

# computer-use-linux (ACTP)

Use this skill whenever the user asks to control, observe, open, close, click, or type into Linux desktop GUI applications through the `computer-use-linux` MCP server (`actp_find` and `actp_run`, regardless of the Hermes MCP server prefix).

Never use a terminal, bash, or `run_shell` for GUI tasks when `actp_run` can do it directly.

## 1. ACTP-IR Syntax Rules

`actp_run` executes a sandbox-free, total-functional `ACTP-IR` plan (no loops, `import`, `eval`, or Python dict comprehensions):

- **Always use keyword arguments** for tool calls: `desktop.launch_app(app="dolphin")`.
- **Read object fields with `get(obj, "field")`** — never `obj.field` or `obj["field"]`.
- **Filter/transform lists with pipes**:
  - `| filter(role == "button" and regex(name, "Save"))`
  - `| select("element_index", "name")`
  - `| slice(0, 10)` or `| limit(10)`
  - `| first()` (extracts the first matching item as an object)
  - `| count()`
- **Single-call and multi-step plans** work with or without a trailing `return` (the final expression or assignment is returned automatically).

## 2. Core `desktop.*` Tools (Discoverable via `actp_find`)

| Tool | Purpose |
| --- | --- |
| `desktop.launch_app(app="...")` | Launch GUI apps directly (`dolphin`, `obs`, `libreoffice-writer`, `libreoffice-draw`, `libreoffice-impress`, `libreoffice-calc`, `blender`, `konsole`, `firefox`, `chrome`, or binary name). |
| `desktop.list_windows()` | List open windows (`window_id`, `pid`, `app_id`, `wm_class`, `title`, `focused`). |
| `desktop.focused_window()` | Inspect the currently focused window. |
| `desktop.activate_window(...)` | Raise & focus a window (`window_id`, `app_id`, `pid`, `wm_class`, `title`). |
| `desktop.get_app_state(...)` | Capture AT-SPI UI tree + `snapshot_id` (always scope with `app_id`, `window_id`, or `title`, and prefer `interactive_only=true`). |
| `desktop.get_tree_page(...)` | Search a cached snapshot when truncated (`snapshot_id`, `query`, `role`, `within`, `offset`). |
| `desktop.screenshot(...)` | Capture a bounded screenshot (`window_id`, `title`, `full_screen`, `monitor`). |
| `desktop.click(...)` | Click by `element_index` / `role`+`name` (+ `snapshot_id`), or raw capture pixels `x`, `y` (`click_count=2` for double-click, `window_title` for title). |
| `desktop.perform_action(...)` | Invoke native AT-SPI action (`press`, `click`, `activate`, `expand`). |
| `desktop.set_value(...)` | Set text/slider value directly (`value="..."`, `element_index`, `snapshot_id`). |
| `desktop.press_key(key="...")` | Send key or chord directly in `key` (e.g. `"Enter"`, `"Alt+F4"`, `"Ctrl+Q"`, `"Ctrl+S"`). Never pass a separate `modifiers` arg. |
| `desktop.type_text(text="...")` | Type literal text into a focused or targeted window (`window_id`, `app_id`, `title`). |
| `desktop.scroll(...)` / `desktop.drag(...)` | Scroll (`direction="down"`, `pages=1`) or drag (`start_x`, `start_y`, `end_x`, `end_y`). |
| `desktop.doctor()` | Check readiness (AT-SPI, compositor windowing, portals, input backends). |

## 3. Standard Workflows

### Open, verify, and close a GUI app
```text
# 1. Launch app directly (no terminal/KRunner)
desktop.launch_app(app="dolphin")
```
Wait briefly if needed by checking `desktop.list_windows()`:
```text
w = desktop.list_windows()
return get(w, "windows") | select("window_id", "app_id", "title", "focused")
```
Focus and close via UI shortcut (`Ctrl+Q` or `Alt+F4`):
```text
w = desktop.list_windows()
win = get(w, "windows") | filter(regex(app_id, "dolphin") or regex(title, "Dolphin")) | first()
wid = get(win, "window_id")
a = desktop.activate_window(window_id=wid)
return desktop.press_key(key="Ctrl+Q", window_id=wid)
```
Then verify closure with `desktop.list_windows()`. If a confirmation dialog or first-run wizard blocks closing, inspect it with `desktop.get_app_state(app_id="...", interactive_only=true)` and click the dialog button via `desktop.click(role="button", name="...", snapshot_id=sid)`.

### Observe and click a UI element in one turn
```text
s = desktop.get_app_state(app_id="dolphin", interactive_only=true)
sid = get(s, "snapshot_id")
return desktop.click(role="button", name="New Folder", snapshot_id=sid, screenshot_after=true)
```

## 4. Pitfalls
- Always scope `desktop.get_app_state` (`app_id`, `window_id`, or `title`); unscoped calls dump the entire desktop tree.
- Pass `screenshot_after=true` or `include_tree=true` on mutating calls (`click`, `press_key`, `type_text`, `activate_window`) to verify state in the same turn.
- On KDE Plasma / GNOME Wayland, the first portal screenshot or input call may show a system consent dialog; if an input fails on first run, check whether consent is needed.
- On `desktop.click` / `desktop.scroll` / `desktop.drag`, use `window_title` (not `title`) when targeting by window title.
