#!/usr/bin/env python3
"""Independent per-body work spread over CPU workers, one ordered result list back.

The analytic commands are pure Python bytecode from end to end -- `capstone` is a C
extension, but every hot loop around it walks thousands of `CsInsn` views in Python -- so one
process is pinned to 1.00 core (measured in `source_code/06_recomp/perf-baseline.md` §5) and
threads buy nothing: the GIL is held for the whole of `draft()`, `recognise()` and
`skeleton()`. Processes are the only lever, and they are cheap here because the work is
already shaped as "one body in, one small record out": the queue is a list of integers, and
a worker returns scalars or text, never a graph of shared objects.

What this module guarantees, and why each one matters to the stand:

  order       `imap` yields in submission order, so the result list is identical to the
              serial one no matter which worker finished first. Nothing upstream may sort by
              completion time; a caller that needs a ranking sorts the whole list afterwards,
              on the same key it would have used serially.
  one writer  workers only compute. Every file, cache span and printed line stays in the
              parent, so a worker cannot half-write a draft or interleave a cache span with
              another worker's.
  optional    `workers=1` runs the same task in this process with no child at all, and it is
              the path `BFMC_WORKERS=1` selects. The serial answer is the reference the
              parallel one is compared against, not a fallback.
  spawn-safe  Windows only spawns, so a child re-imports the driver module and cannot see a
              closure, a lambda or a bound method. A task is therefore named
              `"module:function"` and looked up by `importlib` in the child. The child also
              gets this directory prepended to `sys.path`, because `accel`/`draftbody` are
              scripts, not installed packages.
  interrupt   a Ctrl-C terminates the pool instead of leaving orphans parked on the queue,
              and the exception reaches the caller unchanged.
  failure     a task that raises is reported with its item, never silently dropped: with
              `on_error="raise"` (the default) the first failure stops the wave and re-raises
              in the parent with the item named; with `"collect"` the wave finishes and the
              caller gets `(results, errors)`. `refuse_exit` turns a task's `SystemExit` into
              `None` -- the drafter refuses a body by exiting, and one refused body must not
              kill the worker that owns it.

Worker count defaults to `min(cpu_count, 8)`: on the Ryzen 7 5800X that is the eight
physical cores, and `perf-baseline.md` §14 records what 16 logical threads actually bought
(nothing -- the second sibling per core competes for the same execution units).
"""

import importlib
import multiprocessing
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))

# The measured default. `BFMC_WORKERS=1` is the serial path, `BFMC_WORKERS=0` means "decide
# from the machine", and any other value is taken literally (clamped to the queue length).
DEFAULT_WORKERS = 8


def cpu_count():
    """Logical CPUs Python can see, 1 when it cannot see any."""
    return os.cpu_count() or 1


def default_workers():
    """Workers to use when the caller does not say: `BFMC_WORKERS` or the measured default."""
    raw = os.environ.get("BFMC_WORKERS", "").strip()
    if raw:
        try:
            wanted = int(raw, 0)
        except ValueError:
            raise SystemExit(f"[workers] BFMC_WORKERS={raw!r} is not an integer")
        if wanted > 0:
            return wanted
    return max(1, min(cpu_count(), DEFAULT_WORKERS))


def _resolve(task):
    """`"module:function"` -> the function itself, for the serial path."""
    module_name, _, function = task.partition(":")
    if not function:
        raise SystemExit(f"[workers] task {task!r} is not 'module:function'")
    return getattr(importlib.import_module(module_name), function)


def _prepare():
    """Make the sibling scripts importable in a spawned child."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)


def _call(task, item, refuse_exit):
    """One task's answer, or a marker the parent can tell apart from a real one."""
    _prepare()
    try:
        return _resolve(task)(item)
    except SystemExit:
        if refuse_exit:
            return None
        raise


def run(task, items, workers=None, chunk=1, on_error="raise", refuse_exit=False):
    """Every `items` element through `task`, in submission order.

    `task` is `"module:function"`; `items` must be picklable and small. Returns the results
    list, or `(results, errors)` when `on_error="collect"`, where `errors` holds
    `(item, "Exception: message", tb)` and the matching result slot is `None`.
    """
    items = list(items)
    count = default_workers() if workers is None else int(workers)
    count = max(1, min(count, len(items) or 1))
    if count == 1 or len(items) < 2:
        results, errors = [], []
        for item in items:
            try:
                results.append(_call(task, item, refuse_exit))
            except Exception as error:
                if on_error != "collect":
                    raise RuntimeError(f"[workers] {task} failed on {item!r}") from error
                errors.append((item, f"{type(error).__name__}: {error}", traceback.format_exc()))
                results.append(None)
        return (results, errors) if on_error == "collect" else results

    # One child per worker, and no more: a bigger pool than the queue is pure spawn cost.
    context = multiprocessing.get_context("spawn")
    span = max(1, min(chunk if chunk > 1 else len(items) // (count * 8), 256))
    pool = context.Pool(processes=count)
    results, errors = [], []
    failed = False
    try:
        for item, answer in zip(items, pool.imap(_Worker(task, refuse_exit), items, span)):
            results.append(answer)
            if answer is _FAILED:
                errors.append((item, "task raised", ""))
                results[-1] = None
                if on_error != "collect":
                    raise RuntimeError(f"[workers] {task} failed on {item!r}")
    except BaseException:
        # Any escape (a failed task, SystemExit, Ctrl+C) must take the spawned workers with
        # it; otherwise they survive the command as idle Python processes holding memory and
        # handles. `close + join` waits for the queue to drain instead of stopping it.
        failed = True
        pool.terminate()
        raise
    finally:
        if not failed:
            pool.close()
        pool.join()
    return (results, errors) if on_error == "collect" else results


class _FAILED:
    """Sentinel: the task raised and `on_error` asked to keep going."""


class _Worker:
    """A picklable callable, because a spawned child cannot see the parent's closures."""

    def __init__(self, task, refuse_exit):
        self.task = task
        self.refuse_exit = refuse_exit

    def __call__(self, item):
        try:
            return _call(self.task, item, self.refuse_exit)
        except Exception:
            if os.environ.get("BFMC_WORKER_VERBOSE"):
                sys.stderr.write(f"[workers] {self.task} on {item!r}\n{traceback.format_exc()}")
            return _FAILED


def selftest():
    """`python tools/scripts/workers.py --selftest`: the guarantees above, on toy work."""
    import hashlib
    items = list(range(1, 401))
    serial = [hashlib.blake2b(str(i).encode(), digest_size=8).hexdigest() for i in items]
    for count in (1, 2, 4, 8, 16):
        answer = run("workers:_digest", items, workers=count)
        assert answer == serial, f"{count} worker(s) disagree with the serial answer"
    assert run("workers:_refuse", [1, 2, 3], workers=2, refuse_exit=True) == [None, None, None]
    results, errors = run("workers:_boom", [1, 2], workers=2, on_error="collect")
    assert results == [None, None] and len(errors) == 2, (results, errors)
    try:
        run("workers:_boom", [1, 2], workers=2)
    except RuntimeError:
        pass
    else:
        raise AssertionError("a failing task did not reach the parent")
    leftovers = multiprocessing.active_children()
    assert not leftovers, f"workers left child processes alive: {leftovers}"
    print(f"[workers] selftest ok -- {cpu_count()} logical CPUs, "
          f"default {default_workers()} workers, {len(serial)} items")


def _digest(item):
    import hashlib
    return hashlib.blake2b(str(item).encode(), digest_size=8).hexdigest()


def _refuse(item):
    raise SystemExit(1)


def _boom(item):
    raise ValueError(f"no answer for {item}")


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--selftest", action="store_true", help="prove the pool's guarantees")
    ap.add_argument("--workers", type=int, default=None, help="worker count; 1 is serial")
    args = ap.parse_args(argv)
    if args.selftest:
        selftest()
        return 0
    ap.error("nothing to do: try --selftest")
    return 2


if __name__ == "__main__":
    sys.exit(main())
