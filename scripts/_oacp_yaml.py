# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Ordinary YAML mapping loading from already-read text.

This is not a signed-policy, audit, or duplicate-key-strict loader. Callers
retain their file/snapshot reads, bounded fallback parsers, and error policy.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional, Sequence


#: How much of itself a text may repeat through aliases, as a multiple of its length.
_REPEATS = 10
#: How many values, names and lists one text may have. Nested lists in the largest
#: message allowed take PyYAML a minute, and a message of ours has a few dozen.
_PARTS = 20_000
#: How long a number may be. PyYAML before 6.0.5 reads 1:1:1... as one to the base
#: of 60, and needs most of a minute for one that fills a message.
_DIGITS = 1000


class YAMLMappingError(ValueError):
    """A parsed document has a non-mapping root."""


def bounded(loader_class: Any, *, advisory: Sequence[str] = ()) -> Any:
    """*loader_class*, but it refuses a text that takes for ever.

    A few hundred bytes of nested aliases stand for gigabytes, and the first
    ``str()`` of such a value never ends. Merge keys do it while loading, so
    this looks at the nodes before anything is made of them.

    Everything that another agent wrote is read through this: the message, and
    what its body says in YAML. *advisory* is the path of a value that must not
    decide about the rest: where the aliases or numbers of the whole are too much,
    it becomes null, and the rest is judged without it. Its parts and levels
    still count, for that happens while reading.
    """
    import yaml

    class Bounded(loader_class):
        def __init__(self, text: str) -> None:
            super().__init__(text)
            self._limit = _REPEATS * len(text) + 10_000
            self._parts = 0

        def compose_node(self, parent: Any, index: Any) -> Any:
            self._parts += 1
            if self._parts > _PARTS:
                raise yaml.YAMLError(f"it has more than {_PARTS} parts")
            return super().compose_node(parent, index)

        def get_single_node(self) -> Any:
            node = super().get_single_node()
            if node is not None:
                try:
                    _weigh(node, {}, self._limit)
                except yaml.YAMLError:
                    if not advisory:
                        raise
                    _drop(node, advisory)
                    _weigh(node, {}, self._limit)
            return node

    return Bounded


def too_much(exc: Exception) -> bool:
    """True when a text was refused for its size, so that nobody knows what it says."""
    import yaml

    # PyYAML raises a subclass for each mistake in the text, never this one.
    return type(exc) is yaml.YAMLError or isinstance(exc, RecursionError)


def _drop(node: Any, path: Sequence[str]) -> None:
    import yaml

    for index, (key, value) in enumerate(node.value if isinstance(node, yaml.MappingNode) else ()):
        if key.value != path[0]:
            continue
        if path[1:]:
            _drop(value, path[1:])
        else:
            node.value[index] = (key, yaml.ScalarNode("tag:yaml.org,2002:null", ""))


def _weigh(node: Any, known: Dict[int, float], limit: int) -> float:
    """The length of *node* with each alias written out.

    Raises above *limit*, and for a number that is too long.
    """
    import yaml

    if id(node) in known:
        return known[id(node)]
    known[id(node)] = float("inf")  # until it is known: one that holds itself has no end
    total: float = 1
    if isinstance(node.value, str):
        total += len(node.value)
        if len(node.value) > _DIGITS and node.tag in (
            "tag:yaml.org,2002:int", "tag:yaml.org,2002:float"
        ):
            raise yaml.YAMLError("one of its numbers is too long")
    else:
        for item in node.value:
            for part in item if isinstance(item, tuple) else (item,):
                total += _weigh(part, known, limit)
                if total > limit:
                    raise yaml.YAMLError("its aliases repeat too much of it")
    known[id(node)] = total
    return total


def strip_inline_comment(value: str) -> str:
    """Strip an unquoted comment for the simple, no-PyYAML parsers."""
    quote = None
    for index, char in enumerate(value):
        if char == quote:
            quote = None
        elif quote is None:
            if char == "#":
                return value[:index].strip()
            if char in ("'", '"'):
                quote = char
    return value.strip()


def load_yaml_mapping(
    text: str,
    *,
    string_scalars: bool = False,
    allow_empty: bool = False,
    fallback: Optional[Callable[[str], Any]] = None,
    parse_error: Optional[Callable[[Exception], Exception]] = None,
) -> Dict[str, Any]:
    """Load one mapping using SafeLoader or BaseLoader's string scalars.

    ``allow_empty`` maps a null/empty-document result to an empty mapping.
    A fallback is used only when importing PyYAML fails, never when parsing
    fails. Its errors pass through unchanged. ``parse_error`` lets callers
    retain their native-parser error wording without wrapping fallback errors.
    """
    try:
        import yaml
    except ImportError:
        if fallback is None:
            raise
        loaded = fallback(text)
    else:
        try:
            loaded = yaml.load(
                text, Loader=bounded(yaml.BaseLoader if string_scalars else yaml.SafeLoader)
            )
        except Exception as exc:
            if parse_error is None:
                raise
            raise parse_error(exc) from exc

    if loaded is None and allow_empty:
        return {}
    if not isinstance(loaded, dict):
        raise YAMLMappingError("top-level YAML must be a mapping")
    return loaded
