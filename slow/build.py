"""Pack the page into one file that opens anywhere. python -m slow.build"""

import base64
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLES = ["answer", "far", "lost", "reader", "mixed"]


def page():
    read = lambda name: (HERE / name).read_text(encoding="utf-8")  # noqa: E731
    b64 = lambda name: base64.b64encode((HERE / name).read_bytes()).decode()  # noqa: E731
    # Each module goes in its own function so their private names can't clash.
    def module(name, needs, gives):
        code = re.sub(r"^import [^;]*;\n", "", read(name), flags=re.M)
        code = re.sub(r"^export ", "", code, flags=re.M)
        return f"const {{{gives}}}=(({{{needs}}})=>{{\n{code}\nreturn {{{gives}}};\n}})({{{needs}}});\n"

    core = module("../core.js", "", "decodeFrame,parsePCAP,MAX_BYTES,MAX_PACKETS")
    container = module("../container.js", "decodeFrame,parsePCAP,MAX_BYTES,MAX_PACKETS", "parseCapture,compareTime")
    tcp = module("../tcp.js", "compareTime", "analyzeTCP,tcpOptions,unwrapSequence")
    diagnose = module("diagnose.js", "tcpOptions,unwrapSequence", "diagnose,simplify,SUSPECTS")
    show = re.sub(r"^import [^;]*;\n", "", read("page/page.js"), flags=re.M)
    out = read("page/source.html")
    for key, value in {
        "@@SHOW@@": b64("page/show.woff2"),
        "@@TEXT@@": b64("page/text.woff2"),
        "@@SAMPLES@@": "{" + ",".join(f'{n}:"{b64(f"samples/{n}.pcapng")}"' for n in SAMPLES) + "}",
        "@@CODE@@": core + container + tcp + diagnose + show,
    }.items():
        out = out.replace(key, value)
    return out


if __name__ == "__main__":
    (HERE / "index.html").write_text(page(), encoding="utf-8", newline="\n")
