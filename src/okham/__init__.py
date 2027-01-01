"""Ask, change and remember on a Debian with Okham.

    import okham

    for path, size in okham.obj.query("SELECT path, size FROM files WHERE dir = ?", ("/etc",)):
        print(path, size)
    report = okham.plan.submit({"steps": [{"cmd": "apt-get install -y nginx",
                                             "checks": ["systemctl is-active nginx"]}]})
    notes = okham.ctx.search("nginx port config")
    tag = okham.caps.taint.get("/srv/page.html")

The same daemons as with the commands obj, plan, ctx and cap answer. What goes wrong is an
OkhamRpcError with .code, .retryable and .hint.
"""

from . import caps, ctx, obj, plan
from .exceptions import OkhamRpcError

__all__ = ["OkhamRpcError", "caps", "ctx", "obj", "plan"]
