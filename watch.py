# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "rich>=13",
# ]
# ///
"""
Live dashboard for watching Cursor CLI agents execute the OpenID Federation
implementation plan. Renders each agent's progress in a styled Rich panel
with parsed stream-json output displayed as markdown.

Usage:
    uv run watch.py                  # Auto-discover active sequence
    uv run watch.py --sequence 0002  # Watch a specific sequence
    uv run watch.py --all            # Watch all sequences

Pair with `uv run orchestrate.py` which launches the agents.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from rich.columns import Columns
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

PROJECT_DIR = Path(__file__).resolve().parent
LOGS_DIR = PROJECT_DIR / ".orchestrator" / "logs"
PROMPT_RE = __import__("re").compile(r"^PROMPT_(\d{4})_(\d{4})\.md$")


def _discover_descriptions(prompt_dir: Path) -> dict[str, str]:
    """Scan PROMPT_XXXX_YYYY.md files and extract first heading as description."""
    descs: dict[str, str] = {}
    for entry in sorted(prompt_dir.iterdir()):
        m = PROMPT_RE.match(entry.name)
        if not m or m.group(1) == "0000":
            continue
        task_id = f"{m.group(1)}_{m.group(2)}"
        try:
            with open(entry, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("# "):
                        descs[task_id] = line[2:].strip()
                        break
                else:
                    descs[task_id] = entry.stem
        except OSError:
            descs[task_id] = entry.stem
    return descs


TASK_DESCRIPTIONS: dict[str, str] = _discover_descriptions(PROJECT_DIR)

# ---------------------------------------------------------------------------
# Agent state tracking
# ---------------------------------------------------------------------------


@dataclass
class ToolCallInfo:
    name: str
    detail: str
    completed: bool


@dataclass
class ActivityEntry:
    """A single timestamped event in the agent's activity log."""
    kind: str  # "tool", "assistant", "thinking_summary"
    text: str
    lines: int = 1


@dataclass
class AgentState:
    task_id: str
    description: str
    log_path: Path
    status_path: Path
    file_pos: int = 0
    model: str = ""
    is_running: bool = True
    exit_code: int | None = None
    duration_ms: int | None = None
    first_timestamp_ms: int | None = None
    latest_timestamp_ms: int | None = None
    tool_calls_started: int = 0
    tool_calls_completed: int = 0
    latest_thinking: str = ""
    latest_assistant_md: str = ""
    recent_tools: list[ToolCallInfo] = field(default_factory=list)
    files_written: list[str] = field(default_factory=list)
    activity_log: list[ActivityEntry] = field(default_factory=list)


def extract_tool_info(event: dict) -> ToolCallInfo | None:
    """Extract a human-readable tool description from a tool_call event."""
    tc = event.get("tool_call", {})
    subtype = event.get("subtype", "")
    completed = subtype == "completed"

    for key, value in tc.items():
        if not key.endswith("ToolCall"):
            continue
        base = key.replace("ToolCall", "")
        args = value.get("args", {}) if isinstance(value, dict) else {}
        result = value.get("result", {}) if isinstance(value, dict) else {}

        if base == "read":
            path = args.get("path", "")
            name = Path(path).name if path else "?"
            return ToolCallInfo(base, name, completed)
        elif base == "edit":
            path = args.get("path", "")
            name = Path(path).name if path else "?"
            if completed and isinstance(result, dict):
                success = result.get("success", {})
                added = success.get("linesAdded", 0)
                removed = success.get("linesRemoved", 0)
                return ToolCallInfo(base, f"{name} (+{added}/-{removed})", completed)
            return ToolCallInfo(base, name, completed)
        elif base == "shell":
            cmd = args.get("command", "")
            if len(cmd) > 50:
                cmd = cmd[:47] + "..."
            return ToolCallInfo(base, cmd, completed)
        elif base == "glob":
            pat = args.get("globPattern", "")
            return ToolCallInfo(base, pat, completed)
        elif base == "grep":
            pat = args.get("pattern", "")
            return ToolCallInfo(base, pat, completed)
        elif base == "mcp":
            name = args.get("name", "mcp")
            return ToolCallInfo("mcp", name, completed)
        else:
            return ToolCallInfo(base, "", completed)

    return None


def poll_new_events(agent: AgentState) -> list[dict]:
    """Read new lines from the agent's log file, return parsed JSON events."""
    if not agent.log_path.exists():
        return []

    events = []
    try:
        with open(agent.log_path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(agent.file_pos)
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
            agent.file_pos = f.tell()
    except OSError:
        pass

    return events


def update_agent_state(agent: AgentState, events: list[dict]) -> None:
    """Update agent state from newly parsed events."""
    for event in events:
        etype = event.get("type", "")
        ts = event.get("timestamp_ms")
        if ts:
            if agent.first_timestamp_ms is None:
                agent.first_timestamp_ms = ts
            agent.latest_timestamp_ms = ts

        if etype == "system" and event.get("subtype") == "init":
            agent.model = event.get("model", "")

        elif etype == "thinking":
            if event.get("subtype") == "delta":
                agent.latest_thinking += event.get("text", "")
            elif event.get("subtype") == "completed":
                thinking = agent.latest_thinking.strip()
                if thinking:
                    summary = thinking[:120].replace("\n", " ")
                    if len(thinking) > 120:
                        summary += "..."
                    agent.activity_log.append(
                        ActivityEntry("thinking_summary", summary)
                    )
                agent.latest_thinking = ""

        elif etype == "assistant":
            msg = event.get("message", {})
            content_parts = msg.get("content", [])
            texts = []
            for part in content_parts:
                if isinstance(part, dict) and "text" in part:
                    texts.append(part["text"])
            if texts:
                full_text = "".join(texts)
                agent.latest_assistant_md = full_text
                md_lines = full_text.strip().split("\n")
                agent.activity_log.append(
                    ActivityEntry("assistant", full_text.strip(),
                                  lines=len(md_lines))
                )

        elif etype == "tool_call":
            subtype = event.get("subtype", "")
            if subtype == "started":
                agent.tool_calls_started += 1
            elif subtype == "completed":
                agent.tool_calls_completed += 1
                tc = event.get("tool_call", {})
                edit_data = tc.get("editToolCall", {})
                if edit_data:
                    result = edit_data.get("result", {})
                    success = result.get("success", {})
                    path = success.get("path", "")
                    if path:
                        name = Path(path).name
                        if name not in agent.files_written:
                            agent.files_written.append(name)

            info = extract_tool_info(event)
            if info:
                if info.completed:
                    for i in range(len(agent.recent_tools) - 1, -1, -1):
                        if (
                            agent.recent_tools[i].name == info.name
                            and not agent.recent_tools[i].completed
                        ):
                            agent.recent_tools[i] = info
                            break
                    else:
                        agent.recent_tools.append(info)
                else:
                    agent.recent_tools.append(info)

                if len(agent.recent_tools) > 8:
                    agent.recent_tools = agent.recent_tools[-8:]

                detail = f" {info.detail}" if info.detail else ""
                icon = "+" if info.completed else "~"
                agent.activity_log.append(
                    ActivityEntry("tool", f"{icon} {info.name}{detail}")
                )

        elif etype == "result":
            agent.duration_ms = event.get("duration_ms")
            agent.is_running = False

    # Check status file
    if agent.status_path.exists():
        try:
            agent.exit_code = int(agent.status_path.read_text().strip())
            agent.is_running = False
        except (ValueError, OSError):
            pass


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def format_elapsed(agent: AgentState) -> str:
    """Format elapsed time for display."""
    if agent.duration_ms is not None:
        secs = agent.duration_ms / 1000
    elif agent.first_timestamp_ms and agent.latest_timestamp_ms:
        secs = (agent.latest_timestamp_ms - agent.first_timestamp_ms) / 1000
    else:
        return "..."

    mins = int(secs) // 60
    s = int(secs) % 60
    return f"{mins}:{s:02d}"


def status_indicator(agent: AgentState) -> Text:
    """Build a styled status indicator."""
    if agent.is_running:
        if agent.tool_calls_started == 0 and not agent.model:
            return Text(" STARTING ", style="bold black on yellow")
        return Text(" RUNNING ", style="bold white on blue")
    elif agent.exit_code == 0:
        return Text(" DONE ", style="bold white on green")
    elif agent.exit_code is not None:
        return Text(f" FAILED ({agent.exit_code}) ", style="bold white on red")
    else:
        return Text(" DONE ", style="bold white on green")


def _estimate_lines(entry: ActivityEntry, width: int) -> int:
    """Estimate how many terminal lines an activity entry will consume."""
    if entry.kind == "tool":
        return 1
    if entry.kind == "thinking_summary":
        return 1
    # Assistant markdown: rough estimate based on content width
    text_lines = entry.text.split("\n")
    count = 0
    for line in text_lines:
        count += max(1, (len(line) + width - 1) // width) if line else 1
    return count


def render_agent_panel(agent: AgentState, max_height: int = 30) -> Panel:
    """Render a single agent's state as a Rich Panel, filling it with history."""
    parts: list = []

    # Status line
    status_table = Table.grid(expand=True)
    status_table.add_column(ratio=1)
    status_table.add_column(justify="right")

    left = Text()
    left.append_text(status_indicator(agent))
    left.append(f"  {format_elapsed(agent)}", style="dim")
    left.append(f"  {agent.model}" if agent.model else "", style="dim italic")

    tools_text = Text()
    pending = agent.tool_calls_started - agent.tool_calls_completed
    tools_text.append(f"{agent.tool_calls_completed}", style="green")
    if pending > 0:
        tools_text.append(f"+{pending}", style="yellow")
    tools_text.append(" tools", style="dim")

    status_table.add_row(left, tools_text)
    parts.append(status_table)
    parts.append(Text())

    # Reserve lines: status (2) + panel border/padding (4) + thinking (2 if present)
    reserved = 6
    if agent.latest_thinking.strip():
        reserved += 2

    # Current thinking (if any, shown below status before history)
    if agent.latest_thinking.strip():
        thinking = agent.latest_thinking.strip()
        if len(thinking) > 120:
            thinking = thinking[:117] + "..."
        parts.append(
            Text(f"  {thinking}", style="dim italic magenta")
        )
        parts.append(Text())

    # Files written footer (reserve space if needed)
    footer_lines = 0
    if agent.files_written and not agent.is_running:
        footer_lines = 2

    # Fill remaining space with activity log, most recent at bottom
    budget = max(max_height - reserved - footer_lines, 4)
    panel_width = max(40, 80)  # rough estimate for wrapping

    if agent.activity_log:
        # Walk backward through the log to find how many entries fit
        selected: list[ActivityEntry] = []
        used = 0
        for entry in reversed(agent.activity_log):
            cost = _estimate_lines(entry, panel_width)
            if entry.kind == "assistant":
                cost = min(cost, budget - used)
                if cost <= 0:
                    break
            if used + cost > budget:
                break
            selected.append(entry)
            used += cost

        selected.reverse()

        # Check if we truncated history
        shown_count = len(selected)
        total_count = len(agent.activity_log)
        if shown_count < total_count:
            omitted = total_count - shown_count
            parts.append(
                Text(f"  ... {omitted} earlier events ...", style="dim")
            )

        # Render selected entries
        for entry in selected:
            if entry.kind == "tool":
                if entry.text.startswith("+"):
                    parts.append(
                        Text.from_markup(
                            f"[green]  [/green][dim]{entry.text[2:]}[/dim]"
                        )
                    )
                elif entry.text.startswith("~"):
                    parts.append(
                        Text.from_markup(
                            f"[yellow]  [/yellow][dim]{entry.text[2:]}[/dim]"
                        )
                    )
                else:
                    parts.append(Text(f"  {entry.text}", style="dim"))
            elif entry.kind == "thinking_summary":
                parts.append(
                    Text(f"  {entry.text}", style="dim italic magenta")
                )
            elif entry.kind == "assistant":
                md_text = entry.text
                lines = md_text.split("\n")
                remaining = max(budget - (used - _estimate_lines(entry, panel_width)), 4)
                if len(lines) > remaining:
                    lines = lines[-remaining:]
                    md_text = "...\n" + "\n".join(lines)
                else:
                    md_text = "\n".join(lines)
                parts.append(Text())
                parts.append(Markdown(md_text))
                parts.append(Text())
    elif not agent.activity_log and agent.latest_assistant_md:
        # Fallback for edge cases
        md_text = agent.latest_assistant_md.strip()
        lines = md_text.split("\n")
        if len(lines) > budget:
            lines = lines[-budget:]
            md_text = "...\n" + "\n".join(lines)
        parts.append(Markdown(md_text))

    # Files written summary
    if agent.files_written and not agent.is_running:
        parts.append(Text())
        files_str = ", ".join(agent.files_written[-10:])
        if len(agent.files_written) > 10:
            files_str += f" (+{len(agent.files_written) - 10} more)"
        parts.append(Text(f"  Files: {files_str}", style="dim"))

    title = f"[bold]{agent.task_id}[/bold]  {agent.description}"
    border = "green" if not agent.is_running and agent.exit_code == 0 else (
        "red" if not agent.is_running and agent.exit_code else "blue"
    )

    return Panel(
        Group(*parts) if parts else Text("Waiting for output...", style="dim"),
        title=title,
        border_style=border,
        expand=True,
    )


def build_header(agents: list[AgentState], seq_name: str) -> Panel:
    """Build a header panel with overall status."""
    running = sum(1 for a in agents if a.is_running)
    done = sum(1 for a in agents if not a.is_running and a.exit_code == 0)
    failed = sum(1 for a in agents if not a.is_running and a.exit_code and a.exit_code != 0)

    status_parts = []
    if running:
        status_parts.append(f"[blue]{running} running[/blue]")
    if done:
        status_parts.append(f"[green]{done} done[/green]")
    if failed:
        status_parts.append(f"[red]{failed} failed[/red]")

    table = Table.grid(expand=True)
    table.add_column(ratio=1)
    table.add_column(justify="right")
    table.add_row(
        Text.from_markup(
            f"[bold]OpenID Federation[/bold]  [dim]Sequence {seq_name}[/dim]"
        ),
        Text.from_markup("  ".join(status_parts)),
    )
    return Panel(table, style="dim", height=3)


def build_layout(agents: list[AgentState], seq_name: str) -> Layout:
    """Build a Rich Layout grid for all agent panels."""
    layout = Layout()

    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body"),
    )

    n = len(agents)
    if n == 0:
        layout["body"].update(
            Panel(Text("No agents found. Waiting...", style="dim"), expand=True)
        )
    elif n == 1:
        layout["body"].split_column(Layout(name="agent_0"))
    elif n == 2:
        layout["body"].split_row(
            Layout(name="agent_0"),
            Layout(name="agent_1"),
        )
    elif n == 3:
        layout["body"].split_column(
            Layout(name="top_row"),
            Layout(name="agent_2"),
        )
        layout["top_row"].split_row(
            Layout(name="agent_0"),
            Layout(name="agent_1"),
        )
    else:
        rows = []
        for i in range(0, n, 2):
            row_name = f"row_{i // 2}"
            rows.append(Layout(name=row_name))
        layout["body"].split_column(*rows)
        for i in range(0, n, 2):
            row_name = f"row_{i // 2}"
            if i + 1 < n:
                layout[row_name].split_row(
                    Layout(name=f"agent_{i}"),
                    Layout(name=f"agent_{i + 1}"),
                )
            else:
                layout[row_name].split_column(Layout(name=f"agent_{i}"))

    return layout


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


def discover_sequences() -> list[Path]:
    """Find all seq_* directories sorted by name."""
    if not LOGS_DIR.exists():
        return []
    return sorted(LOGS_DIR.glob("seq_*"))


def find_active_sequence() -> Path | None:
    """Find the latest sequence that has active (unfinished) agents."""
    seq_dirs = discover_sequences()
    for seq_dir in reversed(seq_dirs):
        log_files = list(seq_dir.glob("*.log"))
        if not log_files:
            continue
        has_active = any(
            not seq_dir.joinpath(lf.stem + ".status").exists()
            for lf in log_files
        )
        if has_active:
            return seq_dir
    # No active sequence — return the latest completed one
    return seq_dirs[-1] if seq_dirs else None


def agents_from_seq_dir(seq_dir: Path) -> list[AgentState]:
    """Build AgentState objects from a sequence directory."""
    agents = []
    for log_file in sorted(seq_dir.glob("*.log")):
        task_id = log_file.stem
        agents.append(
            AgentState(
                task_id=task_id,
                description=TASK_DESCRIPTIONS.get(task_id, task_id),
                log_path=log_file,
                status_path=seq_dir / f"{task_id}.status",
            )
        )
    return agents


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------


def _seq_display_name(seq_id: str, agents: list[AgentState]) -> str:
    """Build a display name for a sequence from its agents' descriptions."""
    if not agents:
        return seq_id
    descs = [a.description for a in agents[:2]]
    label = ", ".join(descs)
    if len(agents) > 2:
        label += f" (+{len(agents) - 2})"
    return f"{seq_id}: {label}"


def run_dashboard(seq_dir: Path, follow: bool = True) -> None:
    """Run the live dashboard for agents in a sequence directory."""
    console = Console()
    seq_id = seq_dir.name.replace("seq_", "")
    agents = agents_from_seq_dir(seq_dir)
    seq_name = _seq_display_name(seq_id, agents)
    if not agents:
        console.print(f"[yellow]No log files found in {seq_dir}[/yellow]")
        return

    layout = build_layout(agents, seq_name)

    # Initial poll to catch up with existing log content
    for agent in agents:
        events = poll_new_events(agent)
        update_agent_state(agent, events)

    terminal_height = console.size.height
    panel_height = max((terminal_height - 5) // max(1, (len(agents) + 1) // 2), 10)

    with Live(layout, console=console, refresh_per_second=2, screen=True) as live:
        try:
            while True:
                # Poll for new events
                any_updated = False
                for agent in agents:
                    events = poll_new_events(agent)
                    if events:
                        any_updated = True
                        update_agent_state(agent, events)

                # Check for new log files (agents added mid-run)
                current_ids = {a.task_id for a in agents}
                for log_file in seq_dir.glob("*.log"):
                    if log_file.stem not in current_ids:
                        new_agent = AgentState(
                            task_id=log_file.stem,
                            description=TASK_DESCRIPTIONS.get(
                                log_file.stem, log_file.stem
                            ),
                            log_path=log_file,
                            status_path=seq_dir / f"{log_file.stem}.status",
                        )
                        agents.append(new_agent)
                        agents.sort(key=lambda a: a.task_id)
                        layout = build_layout(agents, seq_name)
                        live.update(layout)

                # Update layout panels
                layout["header"].update(build_header(agents, seq_name))
                for i, agent in enumerate(agents):
                    layout[f"agent_{i}"].update(
                        render_agent_panel(agent, panel_height)
                    )

                # Auto-advance to next sequence when all done
                all_done = all(not a.is_running for a in agents)
                if all_done and follow:
                    # Look for a newer sequence
                    seq_dirs = discover_sequences()
                    current_idx = next(
                        (
                            i
                            for i, d in enumerate(seq_dirs)
                            if d.name == seq_dir.name
                        ),
                        -1,
                    )
                    if current_idx >= 0 and current_idx + 1 < len(seq_dirs):
                        next_dir = seq_dirs[current_idx + 1]
                        next_agents = agents_from_seq_dir(next_dir)
                        if next_agents:
                            seq_dir = next_dir
                            agents = next_agents
                            seq_id = seq_dir.name.replace("seq_", "")
                            seq_name = _seq_display_name(seq_id, agents)
                            layout = build_layout(agents, seq_name)
                            live.update(layout)
                            continue

                if all_done and not follow:
                    time.sleep(1)
                    break

                time.sleep(0.5)

        except KeyboardInterrupt:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Live dashboard for watching Cursor agent orchestration",
    )
    parser.add_argument(
        "--sequence",
        metavar="SEQ",
        help="Watch a specific sequence (e.g. 0001)",
    )
    parser.add_argument(
        "--no-follow",
        action="store_true",
        help="Don't auto-advance to the next sequence",
    )
    parser.add_argument(
        "--wait",
        action="store_true",
        help="Wait for log files to appear if none exist yet",
    )
    args = parser.parse_args()

    if args.sequence:
        seq_dir = LOGS_DIR / f"seq_{args.sequence}"
        if not seq_dir.exists():
            if args.wait:
                console = Console()
                console.print(
                    f"[yellow]Waiting for {seq_dir} to appear...[/yellow]"
                )
                while not seq_dir.exists():
                    time.sleep(1)
            else:
                print(
                    f"Sequence directory not found: {seq_dir}", file=sys.stderr
                )
                print("Available sequences:", file=sys.stderr)
                for d in discover_sequences():
                    print(f"  {d.name}", file=sys.stderr)
                return 1
    else:
        seq_dir = find_active_sequence()
        if seq_dir is None:
            if args.wait:
                console = Console()
                console.print(
                    "[yellow]No sequences found. Waiting for orchestrator to "
                    "start...[/yellow]"
                )
                while seq_dir is None:
                    time.sleep(1)
                    seq_dir = find_active_sequence()
            else:
                print("No log files found.", file=sys.stderr)
                print(f"Expected logs in: {LOGS_DIR}", file=sys.stderr)
                print(
                    "Run `uv run orchestrate.py` first, or use --wait.",
                    file=sys.stderr,
                )
                return 1

    run_dashboard(seq_dir, follow=not args.no_follow)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
