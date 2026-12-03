"""What uploads leave in the browser's memory: as much as they upload, they must not keep. Chromium holds a request's
body for as long as its answer goes unread, out of the garbage collector's reach: a big upload ran a phone's page out
of memory. Measured as the renderer's resident memory after a garbage collection, round after round of uploads.

    BACKEND_BIN=… python sdk/test/browser/test_memory.py      # needs playwright, chromium and socat; Linux"""

import shutil
import sys
from types import SimpleNamespace

from test_flows import call, open_app, static_dir

from e2ee_store_harness import harness

MIB = 1024 * 1024
SIZE = 4 * MIB  # a blob's
BLOBS = 8  # a round's
ROUNDS = 4  # measured
# Playwright drives the page through DevTools, whose Network domain keeps request bodies too, up to its buffer's
# 200 MB: uploads fill it before the first measure.
WARM_UP = 200_000_000 // SIZE + BLOBS
# How much the renderer may grow over the measured rounds' 128 MiB: an allocator's leftovers. Kept, the bodies would
# add about twice what was uploaded.
ALLOWED = 32 * MIB


def resident(pid: int) -> int:
    with open(f"/proc/{pid}/status") as status:
        return next(int(line.split()[1]) * 1024 for line in status if line.startswith("VmRSS:"))


def renderers_memory(browser, page_cdp) -> int:
    """The renderers' resident memory, in bytes, once the page's garbage is collected."""
    page_cdp.send("HeapProfiler.collectGarbage")
    cdp = browser.new_browser_cdp_session()
    try:
        processes = cdp.send("SystemInfo.getProcessInfo")["processInfo"]
    finally:
        cdp.detach()
    return sum(resident(process["id"]) for process in processes if process["type"] == "renderer")


def run(browser, backend, port: int) -> None:
    # A page of its own: the harness's new_device copies every request's body, here hundreds of MB.
    page = browser.new_context(base_url=f"http://localhost:{port}").new_page()
    device = SimpleNamespace(page=page)
    page_cdp = page.context.new_cdp_session(page)
    open_app(device)
    call(device, "signup", backend.setup_token("user", "create", "alice"))

    call(device, "putBlobs", WARM_UP, SIZE)
    measured = [renderers_memory(browser, page_cdp)]
    for _ in range(ROUNDS):
        call(device, "putBlobs", BLOBS, SIZE)
        measured.append(renderers_memory(browser, page_cdp))
    print("renderer memory, after the warm-up and after each round, MiB:", [round(m / MIB) for m in measured], flush=True)
    grew = measured[-1] - measured[0]
    assert grew < ALLOWED, f"the renderer grew {grew / MIB:.0f} MiB while {ROUNDS * BLOBS * SIZE / MIB:.0f} MiB were uploaded"


if __name__ == "__main__":
    app = static_dir()
    try:
        sys.exit(harness(run, str(app)))
    finally:
        shutil.rmtree(app)
