# Sidecar NDJSON Protocol

All messages are newline-delimited JSON.

## Control messages

Sent from Python monitor to sidecar stdin.

### Scope

```json
{"op":"scope","pgid":1234,"generation":1}
```

Sets the process group to monitor. `generation` increments every time the MCP
server restarts.

### Mark begin

```json
{"op":"mark","phase":"begin","call_id":"uuid","tool":"tool_name"}
```

Starts attributing in-scope runtime events to `call_id`.

### Mark end

```json
{"op":"mark","phase":"end","call_id":"uuid"}
```

Ends the active call window. The sidecar may continue assigning a small trailing
grace window to the call before returning to ambient.

## Event messages

Sent from sidecar stdout to Python monitor.

Common fields:

- `type`: `exec`, `process_spawn`, `connect`, `bind`, `listen`, `file_open`,
  `file_delete`, `file_mkdir`, `file_rename`, `file_symlink`, `file_link`,
  `file_chmod`, `ptrace`, `drop`, or `status`.
- `bucket`: `startup`, `call`, or `ambient`.
- `call_id`: present for call-attributed events.
- `pid`, `comm`, `ts_ns`: process id, command name, and sidecar timestamp.

The eBPF backend captures these from `syscalls:sys_enter_*` tracepoints
(`execve`/`execveat`, `fork`/`vfork`/`clone`, `connect`, `sendto`, `bind`,
`listen`, `open`/`openat`/`openat2`/`creat`, `mkdir`/`mkdirat`,
`unlink`/`unlinkat`/`rmdir`, `chmod`/`fchmodat`, `rename`/`renameat`/
`renameat2`, `symlink`/`symlinkat`, `link`/`linkat`, privilege-change
syscalls, signals, kernel-tamper syscalls, and `ptrace`).

### Exec

```json
{"type":"exec","bucket":"call","call_id":"uuid","pid":42,"comm":"sh","argv":["/usr/bin/curl"]}
```

### Connect

`proto` is `tcp` for `connect` and `udp` for `sendto`.

```json
{"type":"connect","bucket":"call","call_id":"uuid","pid":42,"proto":"tcp","dst":"203.0.113.7:443"}
```

### Bind / listen

```json
{"type":"bind","bucket":"call","call_id":"uuid","pid":42,"proto":"tcp","dst":"0.0.0.0:8080"}
{"type":"listen","bucket":"call","call_id":"uuid","pid":42,"fd":3,"backlog":128}
```

### File open

```json
{"type":"file_open","bucket":"call","call_id":"uuid","pid":42,"path":"/home/me/.ssh/id_ed25519","flags":"O_RDONLY"}
```

### File mutation

```json
{"type":"file_mkdir","bucket":"call","call_id":"uuid","pid":42,"path":"/etc/mcp"}
{"type":"file_rename","bucket":"call","call_id":"uuid","pid":42,"path":"/etc/mcp.new"}
{"type":"file_symlink","bucket":"call","call_id":"uuid","pid":42,"path":"/etc/mcp.link"}
{"type":"file_link","bucket":"call","call_id":"uuid","pid":42,"path":"/etc/mcp.hard"}
{"type":"file_delete","bucket":"call","call_id":"uuid","pid":42,"path":"/etc/mcp"}
{"type":"file_chmod","bucket":"call","call_id":"uuid","pid":42,"path":"/etc/mcp","mode":"755"}
```

### Process spawn / ptrace

```json
{"type":"process_spawn","bucket":"call","call_id":"uuid","pid":42,"comm":"python","flags":0}
{"type":"ptrace","bucket":"call","call_id":"uuid","pid":42,"request":16,"target_pid":100}
```

### Drop

```json
{"type":"drop","count":17,"reason":"ring_buffer_full"}
```
