# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "libtmux>=0.37",
# ]
# ///
"""
Orchestrates execution of Cursor CLI agents in tmux, running tasks in series
and parallel based on PROMPT_XXXX_YYYY.md files discovered in a directory.

Naming convention:
    PROMPT_0000_0001.md          Shared context (always sequence 0000)
    PROMPT_SSSS_PPPP.md          Sequence SSSS, parallel slot PPPP

Files sharing the same SSSS run in parallel.  Sequences run in order.

Usage:
    uv run orchestrate.py                          # Discover & run all
    uv run orchestrate.py --start-from 0005        # Continue from seq 0005
    uv run orchestrate.py --only 0003              # Run only sequence 0003
    uv run orchestrate.py --prompt-dir ./prompts   # Scan a different directory
    uv run orchestrate.py --dry-run                # Show the plan
    uv run orchestrate.py --dry-run --start-from 0005

The tmux session is reused when --start-from is given so new windows
appear alongside windows from earlier runs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import textwrap
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import libtmux

SESSION_NAME = "openid-federation"
PROMPT_RE = re.compile(r"^PROMPT_(\d{4})_(\d{4})\.md$")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Task:
    id: str  # e.g. "0005_0001"
    prompt_file: str  # e.g. "PROMPT_0005_0001.md"
    description: str  # first heading from the file


@dataclass
class Sequence:
    name: str  # e.g. "0005"
    tasks: list[Task]

    @property
    def description(self) -> str:
        if len(self.tasks) == 1:
            return self.tasks[0].description
        prefix = f"{len(self.tasks)} parallel"
        descs = ", ".join(t.description for t in self.tasks[:3])
        if len(self.tasks) > 3:
            descs += f" (+{len(self.tasks) - 3} more)"
        return f"{prefix}: {descs}"


# ---------------------------------------------------------------------------
# Dynamic discovery
# ---------------------------------------------------------------------------


def extract_heading(path: Path) -> str:
    """Read the first markdown heading from a file."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith("# "):
                    return line[2:].strip()
    except OSError:
        pass
    return path.stem


def discover_prompts(prompt_dir: Path) -> tuple[Path | None, list[Sequence]]:
    """
    Scan prompt_dir for PROMPT_XXXX_YYYY.md files.

    Returns (shared_context_path, sequences) where sequences is sorted
    by sequence number and excludes the 0000 shared-context sequence.
    """
    shared_context: Path | None = None
    groups: dict[str, list[tuple[str, Path]]] = defaultdict(list)

    for entry in sorted(prompt_dir.iterdir()):
        m = PROMPT_RE.match(entry.name)
        if not m:
            continue
        seq_num, par_num = m.group(1), m.group(2)
        task_id = f"{seq_num}_{par_num}"

        if seq_num == "0000":
            shared_context = entry
            continue

        groups[seq_num].append((task_id, entry))

    sequences: list[Sequence] = []
    for seq_num in sorted(groups):
        tasks = []
        for task_id, path in sorted(groups[seq_num]):
            tasks.append(
                Task(
                    id=task_id,
                    prompt_file=path.name,
                    description=extract_heading(path),
                )
            )
        sequences.append(Sequence(name=seq_num, tasks=tasks))

    return shared_context, sequences


# ---------------------------------------------------------------------------
# Agent launching
# ---------------------------------------------------------------------------


def build_task_prompt(task: Task, shared_context_file: str) -> str:
    """Build the prompt string that gets passed to the cursor agent CLI."""
    return (
        f"You are implementing part of an OpenID Federation POC. "
        f"First, read the file {shared_context_file} — it contains the shared "
        f"reference context: spec summary, architecture, patterns, and constraints "
        f"that apply to every implementation task. "
        f"Then, read the file {task.prompt_file} — it contains your specific "
        f"implementation task with detailed deliverables. "
        f"Implement everything described in {task.prompt_file}. "
        f"Do not ask questions — proceed with implementation using your best judgment "
        f"for any decisions not explicitly specified."
    )


def write_task_script(
    task: Task,
    project_dir: Path,
    log_file: Path,
    status_file: Path,
    shared_context_file: str,
    model: str | None = None,
    agent_cmd: str = "cursor",
) -> Path:
    """Write a shell script that runs a single agent task and records its exit status."""
    prompt = build_task_prompt(task, shared_context_file)

    agent_args = [
        agent_cmd,
        "agent",
        "-p",
        "--force",
        "--approve-mcps",
        "--output-format", "stream-json",
    ]
    if model:
        agent_args.extend(["--model", model])

    agent_args.append(prompt)

    def shell_quote(s: str) -> str:
        return "'" + s.replace("'", "'\\''") + "'"

    quoted_args = " ".join(shell_quote(a) for a in agent_args)

    script = textwrap.dedent(f"""\
        #!/usr/bin/env bash
        set -o pipefail

        cd {shell_quote(str(project_dir))}

        echo "=== Task {task.id}: {task.description} ==="
        echo "=== Prompt file: {task.prompt_file} ==="
        echo "=== Log: {log_file} ==="
        echo "=== Started: $(date -Iseconds) ==="
        echo ""

        {quoted_args} 2>&1 | tee {shell_quote(str(log_file))}
        exit_code=${{PIPESTATUS[0]}}

        echo ""
        echo "=== Finished: $(date -Iseconds) ==="
        echo "=== Exit code: $exit_code ==="

        echo "$exit_code" > {shell_quote(str(status_file))}
    """)

    script_path = log_file.parent / f"{task.id}.sh"
    script_path.write_text(script)
    script_path.chmod(0o755)
    return script_path


# ---------------------------------------------------------------------------
# Log parsing
# ---------------------------------------------------------------------------


def parse_agent_log(log_file: Path) -> dict:
    """Parse stream-json log to extract summary info."""
    if not log_file.exists():
        return {}

    events = []
    for line in log_file.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            pass

    summary: dict = {
        "total_events": len(events),
        "tool_calls": 0,
        "duration_ms": None,
        "model": None,
    }

    for event in events:
        etype = event.get("type", "")
        if etype == "system" and event.get("subtype") == "init":
            summary["model"] = event.get("model")
        elif etype == "tool_call":
            summary["tool_calls"] += 1
        elif etype == "result":
            summary["duration_ms"] = event.get("duration_ms")

    return summary


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def wait_for_tasks(
    tasks: list[Task],
    status_files: dict[str, Path],
    poll_interval: float = 5.0,
    timeout: float = 1800.0,
) -> dict[str, int]:
    """Poll status files until all tasks have completed or timeout is reached."""
    start = time.monotonic()
    results: dict[str, int] = {}
    pending = set(t.id for t in tasks)

    while pending:
        elapsed = time.monotonic() - start
        if elapsed > timeout:
            print(f"\n  TIMEOUT after {elapsed:.0f}s — {len(pending)} task(s) still running")
            for tid in pending:
                results[tid] = -1
            break

        for tid in list(pending):
            sf = status_files[tid]
            if sf.exists():
                try:
                    exit_code = int(sf.read_text().strip())
                except (ValueError, OSError):
                    continue
                results[tid] = exit_code
                pending.discard(tid)

                status = "OK" if exit_code == 0 else f"FAILED (exit {exit_code})"
                print(f"  [{tid}] {status}")

        if pending:
            remaining = ", ".join(sorted(pending))
            mins = int(elapsed) // 60
            secs = int(elapsed) % 60
            print(
                f"  ... waiting ({mins:02d}:{secs:02d} elapsed, "
                f"pending: {remaining})",
                end="\r",
            )
            time.sleep(poll_interval)

    print()
    return results


def run_sequence(
    session: libtmux.Session,
    sequence: Sequence,
    project_dir: Path,
    logs_dir: Path,
    shared_context_file: str,
    model: str | None = None,
    agent_cmd: str = "cursor",
    timeout: float = 1800.0,
) -> bool:
    """Run all tasks in a sequence in parallel, wait for completion, return success."""
    seq_dir = logs_dir / f"seq_{sequence.name}"
    seq_dir.mkdir(parents=True, exist_ok=True)

    status_files: dict[str, Path] = {}

    for task in sequence.tasks:
        log_file = seq_dir / f"{task.id}.log"
        status_file = seq_dir / f"{task.id}.status"
        status_files[task.id] = status_file

        status_file.unlink(missing_ok=True)

        script_path = write_task_script(
            task, project_dir, log_file, status_file,
            shared_context_file, model, agent_cmd,
        )

        window_name = f"{task.id}-{task.description[:30].replace(' ', '-').lower()}"
        window = session.new_window(
            window_name=window_name,
            start_directory=str(project_dir),
        )

        pane = window.active_pane
        pane.send_keys(f"bash {script_path}", enter=True)

    print(f"  Launched {len(sequence.tasks)} agent(s) in tmux session '{SESSION_NAME}'")
    print(f"  Attach with: tmux attach -t {SESSION_NAME}")
    print(f"  Logs in: {seq_dir}")
    print()

    results = wait_for_tasks(
        sequence.tasks, status_files, timeout=timeout,
    )

    all_ok = True
    for task in sequence.tasks:
        exit_code = results.get(task.id, -1)
        log_file = seq_dir / f"{task.id}.log"
        summary = parse_agent_log(log_file)

        duration = summary.get("duration_ms")
        duration_str = f"{duration / 1000:.1f}s" if duration else "?"
        tool_calls = summary.get("tool_calls", 0)
        used_model = summary.get("model", "?")

        if exit_code != 0:
            all_ok = False
            print(f"  FAIL  {task.id} | {task.description} | exit={exit_code}")
        else:
            print(
                f"  OK    {task.id} | {task.description} "
                f"| {duration_str}, {tool_calls} tool calls, model={used_model}"
            )

    return all_ok


def get_or_create_session(
    server: libtmux.Server,
    project_dir: Path,
    reuse: bool,
) -> libtmux.Session:
    """Get an existing tmux session or create a new one.

    When reuse=True, return the existing session if found (for --start-from).
    When reuse=False, kill any existing session and create fresh.
    """
    existing = None
    for s in server.sessions:
        if s.session_name == SESSION_NAME:
            existing = s
            break

    if existing and reuse:
        print(f"  Reusing existing tmux session '{SESSION_NAME}'")
        return existing

    if existing:
        print(f"  Killing existing tmux session '{SESSION_NAME}'...")
        existing.kill()

    session = server.new_session(
        session_name=SESSION_NAME,
        start_directory=str(project_dir),
        window_name="orchestrator",
    )

    orch_pane = session.active_window.active_pane
    orch_pane.send_keys(
        "echo '=== Agent Orchestrator ==='; "
        "echo 'This window shows orchestrator status.'; "
        "echo 'Other windows run individual Cursor agents.'; "
        "echo ''",
        enter=True,
    )

    return session


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Orchestrate Cursor CLI agents based on discovered PROMPT_XXXX_YYYY.md files",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Prompt file naming convention:
              PROMPT_0000_0001.md   Shared context (read by every agent)
              PROMPT_SSSS_PPPP.md   Sequence SSSS, parallel slot PPPP

            Files sharing the same sequence number run in parallel.
            Sequences execute in numeric order.

            When --start-from is used the existing tmux session is
            reused so new agent windows appear alongside earlier ones.
        """),
    )
    parser.add_argument(
        "--prompt-dir",
        metavar="DIR",
        help="Directory to scan for PROMPT_*.md files (default: script directory)",
    )
    parser.add_argument(
        "--start-from",
        metavar="SEQ",
        help="Start from this sequence number, reusing the existing tmux session",
    )
    parser.add_argument(
        "--only",
        metavar="SEQ",
        help="Run only this sequence number",
    )
    parser.add_argument(
        "--model",
        metavar="MODEL",
        help="AI model to use (e.g. claude-4.5-sonnet, gpt-5.3-codex)",
        default="gpt-5.3-codex",
    )
    parser.add_argument(
        "--agent-cmd",
        metavar="CMD",
        default="cursor",
        help="Agent CLI command (default: cursor)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1800.0,
        metavar="SECS",
        help="Max seconds to wait per sequence (default: 1800)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show the execution plan without launching agents",
    )
    args = parser.parse_args()

    project_dir = Path(__file__).resolve().parent
    prompt_dir = Path(args.prompt_dir).resolve() if args.prompt_dir else project_dir

    # Discover prompt files
    shared_context_path, sequences = discover_prompts(prompt_dir)

    if not sequences:
        print("ERROR: No PROMPT_XXXX_YYYY.md files found in:", prompt_dir, file=sys.stderr)
        return 1

    if shared_context_path is None:
        print("WARNING: No PROMPT_0000_*.md shared context file found.", file=sys.stderr)
        shared_context_file = ""
    else:
        shared_context_file = shared_context_path.name

    # Filter sequences
    if args.only:
        sequences = [s for s in sequences if s.name == args.only]
        if not sequences:
            all_names = ", ".join(s.name for s in discover_prompts(prompt_dir)[1])
            print(f"ERROR: No sequence '{args.only}'. Available: {all_names}", file=sys.stderr)
            return 1
    elif args.start_from:
        idx = next(
            (i for i, s in enumerate(sequences) if s.name >= args.start_from),
            None,
        )
        if idx is None:
            print(f"ERROR: No sequences >= '{args.start_from}'", file=sys.stderr)
            return 1
        sequences = sequences[idx:]

    # Validate prompt files
    for seq in sequences:
        for task in seq.tasks:
            pf = prompt_dir / task.prompt_file
            if not pf.exists():
                print(f"ERROR: Prompt file not found: {pf}", file=sys.stderr)
                return 1

    # Dry run
    if args.dry_run:
        print("=" * 60)
        print("  EXECUTION PLAN (dry run)")
        print("=" * 60)
        for i, seq in enumerate(sequences):
            par_label = "parallel" if len(seq.tasks) > 1 else "single"
            print(f"\n  Sequence {seq.name} ({par_label}, {len(seq.tasks)} agent(s))")
            for task in seq.tasks:
                print(f"    -> [{task.id}] {task.description}")
                print(f"       Prompt: {task.prompt_file}")
            if i < len(sequences) - 1:
                print(f"    -- wait for all {len(seq.tasks)} agent(s) to complete --")
        print()
        if shared_context_file:
            print(f"  Shared context: {shared_context_file}")
        print(f"  Prompt directory: {prompt_dir}")
        if args.model:
            print(f"  Model: {args.model}")
        print(f"  Agent command: {args.agent_cmd}")
        if args.start_from:
            print(f"  Tmux session: reuse existing '{SESSION_NAME}'")
        print()
        return 0

    # Set up logs directory
    logs_dir = project_dir / ".orchestrator" / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    # Connect to tmux — reuse session when continuing from a later sequence
    server = libtmux.Server()
    reuse_session = args.start_from is not None
    session = get_or_create_session(server, project_dir, reuse=reuse_session)

    print()
    print("=" * 60)
    print("  Agent Orchestrator")
    print("=" * 60)
    print()
    print(f"  Project:    {project_dir}")
    print(f"  Prompts:    {prompt_dir}")
    print(f"  Logs:       {logs_dir}")
    print(f"  Session:    tmux attach -t {SESSION_NAME}")
    if args.model:
        print(f"  Model:      {args.model}")
    print(f"  Agent:      {args.agent_cmd}")
    print(f"  Timeout:    {args.timeout:.0f}s per sequence")
    print(f"  Sequences:  {sequences[0].name} -> {sequences[-1].name} "
          f"({sum(len(s.tasks) for s in sequences)} total tasks)")
    print()

    # Run sequences in order
    failed_sequences: list[str] = []

    for i, seq in enumerate(sequences):
        par_count = f"{len(seq.tasks)} parallel" if len(seq.tasks) > 1 else "1"
        print(f"{'=' * 60}")
        print(f"  Sequence {seq.name} ({par_count} agent(s))")
        for task in seq.tasks:
            print(f"    [{task.id}] {task.description}")
        print(f"{'=' * 60}")
        print()

        success = run_sequence(
            session=session,
            sequence=seq,
            project_dir=project_dir,
            logs_dir=logs_dir,
            shared_context_file=shared_context_file,
            model=args.model,
            agent_cmd=args.agent_cmd,
            timeout=args.timeout,
        )

        if not success:
            failed_sequences.append(seq.name)
            print(f"\n  Sequence {seq.name} had failures.")
            if i < len(sequences) - 1:
                print(
                    f"  Continuing to next sequence despite failures. "
                    f"Use --start-from {sequences[i + 1].name} to retry from next."
                )
            print()
        else:
            print(f"\n  Sequence {seq.name} completed successfully.\n")

    # Final summary
    print("=" * 60)
    print("  FINAL SUMMARY")
    print("=" * 60)
    print()

    if failed_sequences:
        print(f"  FAILURES in sequences: {', '.join(failed_sequences)}")
        print(f"  Review logs in: {logs_dir}")
        print(f"  Review tmux windows: tmux attach -t {SESSION_NAME}")
        return 1

    print("  All sequences completed successfully!")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
