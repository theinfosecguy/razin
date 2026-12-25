"""Constants for following sensitive data between Python files."""

from __future__ import annotations

# Exceeding one of these limits is reported as a coverage gap.
MAX_FLOW_ROUNDS: int = 32
MAX_FLOW_WORK: int = 10_000_000

FILE_READ_METHODS: frozenset[str] = frozenset({"open", "read_bytes", "read_text"})
WRITE_MODE_CHARACTERS: frozenset[str] = frozenset("wax")
ENVIRONMENT_READ_CALLS: frozenset[str] = frozenset({"os.environ.get", "os.getenv"})
# The result of these calls does not reveal the value.
NEUTRAL_CALLS: frozenset[str] = frozenset({"bool", "isinstance", "len", "type"})
# The response to a request with a credential is not itself a credential.
REQUEST_LIBRARIES: tuple[str, ...] = ("httpx.", "requests.")
# Methods that store their arguments in the object.
MUTATING_METHODS: frozenset[str] = frozenset({"add", "append", "extend", "insert", "setdefault", "update"})

# Marks a class of the package, which must not be taken for a library with the same name.
LOCAL_CLASS_FORMAT: str = "<class>.{name}"

READS_ACTION: str = "reads sensitive data"
RETURNED_ACTION: str = "gets it from {name}()"
PASSED_ACTION: str = "passes it to {name}()"
SENT_ACTION: str = "sends it in a network request"
