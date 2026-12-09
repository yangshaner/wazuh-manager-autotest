import re
from typing import Any, List

from core.exceptions import JSONPathError

_TOKEN_RE = re.compile(r"(?:\.([A-Za-z_][\w]*)|\[(\d+)\])")


def _tokens(path: str) -> List[Any]:
    path = path.strip()
    if not path.startswith("$"):
        raise JSONPathError(f"JSONPath must start with $: {path}", path=path)
    body = path[1:]
    if body == "":
        return []

    tokens = []
    pos = 0
    if body[0] == ".":
        pass
    elif body[0] == "[":
        pass
    else:
        raise JSONPathError(f"illegal JSONPath: {path}", path=path)

    for match in _TOKEN_RE.finditer(body):
        if match.start() != pos:
            raise JSONPathError(f"JSONPath cannot parse the segment at {pos}: {path}",
                                path=path, position=pos)
        pos = match.end()
        if match.group(1) is not None:
            tokens.append(("key", match.group(1)))
        else:
            tokens.append(("index", int(match.group(2))))

    if pos != len(body):
        raise JSONPathError(f"illegal JSONPath tail: {path}", path=path)
    return tokens


def find(data: Any, path: str) -> List[Any]:
    try:
        tokens = _tokens(path)
    except JSONPathError:
        return []

    current = [data]
    for kind, value in tokens:
        nxt = []
        for node in current:
            if kind == "key" and isinstance(node, dict) and value in node:
                nxt.append(node[value])
            elif kind == "index" and isinstance(node, list) and 0 <= value < len(node):
                nxt.append(node[value])
        current = nxt
        if not current:
            return []
    return current
