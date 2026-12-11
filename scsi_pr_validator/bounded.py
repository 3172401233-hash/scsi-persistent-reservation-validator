"""Deterministic bounded containers used by the validation plane."""

from __future__ import annotations

from collections import deque
from typing import Callable, Generic, Iterable, Iterator, TypeVar

from .errors import CapacityExceeded

T = TypeVar("T")
K = TypeVar("K")
V = TypeVar("V")


class BoundedMap(Generic[K, V]):
    """Dictionary with a hard entry limit.

    Active protocol objects use ``evict_oldest=False`` so a full registry fails
    closed instead of silently removing a live registration or path.  Ledgers
    may use eviction because their only purpose is recent-history retention.
    """

    def __init__(self, maxsize: int, label: str = "bounded-map") -> None:
        if maxsize < 1:
            raise ValueError("maxsize must be positive")
        self.maxsize = maxsize
        self.label = label
        self._data: dict[K, V] = {}

    def __len__(self) -> int:
        return len(self._data)

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __getitem__(self, key: K) -> V:
        return self._data[key]

    def __iter__(self) -> Iterator[K]:
        return iter(self._data)

    def get(self, key: K, default: V | None = None) -> V | None:
        return self._data.get(key, default)

    def keys(self) -> Iterable[K]:
        return self._data.keys()

    def values(self) -> Iterable[V]:
        return self._data.values()

    def items(self) -> Iterable[tuple[K, V]]:
        return self._data.items()

    def put(self, key: K, value: V, *, evict_oldest: bool = False) -> None:
        if key not in self._data and len(self._data) >= self.maxsize:
            if not evict_oldest:
                raise CapacityExceeded(
                    f"{self.label} reached hard limit {self.maxsize}",
                    details={"limit": self.maxsize, "size": len(self._data)},
                )
            oldest = next(iter(self._data))
            del self._data[oldest]
        self._data[key] = value

    def pop(self, key: K, default: V | None = None) -> V | None:
        return self._data.pop(key, default)

    def clear(self) -> None:
        self._data.clear()

    def to_list(self) -> list[V]:
        return list(self._data.values())


class BoundedQueue(Generic[T]):
    """FIFO queue whose enqueue path rejects overflow instead of dropping."""

    def __init__(self, maxsize: int, label: str = "bounded-queue") -> None:
        if maxsize < 1:
            raise ValueError("maxsize must be positive")
        self.maxsize = maxsize
        self.label = label
        self._items: deque[T] = deque()

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[T]:
        return iter(self._items)

    def enqueue(self, item: T) -> None:
        if len(self._items) >= self.maxsize:
            raise CapacityExceeded(
                f"{self.label} reached hard limit {self.maxsize}",
                details={"limit": self.maxsize, "size": len(self._items)},
            )
        self._items.append(item)

    def dequeue(self) -> T:
        return self._items.popleft()

    def peek(self) -> T | None:
        return self._items[0] if self._items else None

    def remove_where(self, predicate: Callable[[T], bool]) -> list[T]:
        removed: list[T] = []
        kept: deque[T] = deque()
        while self._items:
            item = self._items.popleft()
            if predicate(item):
                removed.append(item)
            else:
                kept.append(item)
        self._items = kept
        return removed

    def clear(self) -> list[T]:
        items = list(self._items)
        self._items.clear()
        return items

    def to_list(self) -> list[T]:
        return list(self._items)


class BoundedRing(Generic[T]):
    """Fixed-capacity event/generation ring with deterministic retention."""

    def __init__(self, maxsize: int, label: str = "bounded-ring") -> None:
        if maxsize < 1:
            raise ValueError("maxsize must be positive")
        self.maxsize = maxsize
        self.label = label
        self._items: deque[T] = deque(maxlen=maxsize)

    def __len__(self) -> int:
        return len(self._items)

    def append(self, item: T) -> None:
        self._items.append(item)

    def to_list(self) -> list[T]:
        return list(self._items)
