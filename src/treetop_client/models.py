from __future__ import annotations

import enum
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from typing import Generic, Literal, NoReturn, TypeAlias, TypedDict, TypeVar, cast, override

JsonPrimitive: TypeAlias = str | int | float | bool | None
JsonObject: TypeAlias = dict[str, "JsonValue"]
JsonArray: TypeAlias = list["JsonValue"]
JsonValue: TypeAlias = JsonPrimitive | JsonObject | JsonArray


def _no_colon(value: str, *, field_name: str) -> None:
    if ":" in value:
        raise ValueError(f"{field_name} may not contain ':' - got {value!r}")


def _expect_str(value: JsonValue | None, *, field_name: str) -> str:
    if isinstance(value, str):
        return value
    raise ValueError(f"{field_name} must be a string, got {type(value).__name__}")


def _expect_int(value: JsonValue | None, *, field_name: str) -> int:
    if type(value) is int:
        return value
    raise ValueError(f"{field_name} must be an int, got {type(value).__name__}")


def _expect_bool(value: JsonValue | None, *, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ValueError(f"{field_name} must be a bool, got {type(value).__name__}")


def _expect_dict(value: JsonValue | None, *, field_name: str) -> JsonObject:
    if isinstance(value, dict):
        return value
    raise ValueError(f"{field_name} must be an object, got {type(value).__name__}")


def _expect_list(value: JsonValue | None, *, field_name: str) -> JsonArray:
    if isinstance(value, list):
        return value
    raise ValueError(f"{field_name} must be an array, got {type(value).__name__}")


def _expect_optional_str(value: JsonValue | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    raise ValueError(f"{field_name} must be a string or null, got {type(value).__name__}")


@lru_cache(maxsize=256)
def _datetime_from_api(value: str) -> datetime:
    """Parse the small, highly repetitive set of server version timestamps."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class Endpoint(enum.Enum):
    LIVEZ = "/livez"
    READYZ = "/readyz"
    OPENAPI = "/openapi.json"
    METRICS = "/metrics"
    VERSION = "/api/v1/version"
    STATUS = "/api/v1/status"
    POLICIES = "/api/v1/policies"
    SCHEMA = "/api/v1/schema"
    AUTHORIZE = "/api/v1/authorize"


class Decision(str, enum.Enum):
    ALLOW = "Allow"
    DENY = "Deny"


def _decision_from_api(value: str) -> Decision:
    if value == "Allow":
        return Decision.ALLOW
    if value == "Deny":
        return Decision.DENY
    return Decision(value)


@dataclass(slots=True, frozen=True)
class QualifiedId:
    id: str
    namespace: list[str] = field(default_factory=list)

    def __post_init__(self):
        _no_colon(self.id, field_name="QualifiedId.id")
        for ns in self.namespace:
            _no_colon(ns, field_name="QualifiedId.namespace element")

    def to_api(self) -> JsonObject:
        return {"id": self.id, "namespace": self.namespace}  # pyright: ignore[reportReturnType]

    @override
    def __str__(self) -> str:
        if self.namespace:
            return f"{'::'.join(self.namespace)}::{self.id}"
        return self.id


@dataclass(slots=True, frozen=True)
class Group:
    id: QualifiedId

    def to_api(self) -> JsonObject:
        return self.id.to_api()

    @classmethod
    def new(
        cls,
        id: str,
        namespace: list[str] | None = None,
    ) -> Group:
        """Create a new Group with a QualifiedId."""
        return cls(id=QualifiedId(id=id, namespace=namespace or []))

    @override
    def __str__(self) -> str:
        return str(self.id)


@dataclass(slots=True, frozen=True)
class Action:
    id: QualifiedId

    def to_api(self) -> JsonObject:
        return self.id.to_api()

    @classmethod
    def new(
        cls,
        id: str,
        namespace: list[str] | None = None,
    ) -> Action:
        """Create a new Action."""
        return cls(id=QualifiedId(id=id, namespace=namespace or []))

    @override
    def __str__(self) -> str:
        return str(self.id)


@dataclass(slots=True, frozen=True)
class User:
    id: QualifiedId
    groups: list[Group] = field(default_factory=list)

    def to_api(self) -> JsonObject:
        return {
            **self.id.to_api(),
            "groups": [group.to_api() for group in self.groups],
        }

    @classmethod
    def new(
        cls,
        id: str,
        namespace: list[str] | None = None,
        groups: list[str] | None = None,
    ) -> User:
        """Create a new User.

        Note that this interface assumes that groups share the same namespace as the user.
        If groups are in a different namespace, you should create the object manually.

        Args:
            id: The user ID.
            namespace: Optional namespace for the user ID.
            groups: Optional list of group IDs. If provided, they will be converted to Group objects
                     with the same namespace as the user.
        Returns:
            A User object with the given ID, namespace, and groups.
        """
        user_namespace = namespace or []
        return cls(
            id=QualifiedId(id=id, namespace=user_namespace),
            groups=[
                Group(
                    id=QualifiedId(
                        id=group_id,
                        namespace=user_namespace if user_namespace else [],
                    )
                )
                for group_id in groups or []
            ],
        )

    @override
    def __str__(self) -> str:
        return str(self.id)


Principal = User | Group


class ResourceAttributeType(str, enum.Enum):
    STRING = "String"
    NUMBER = "Long"
    BOOLEAN = "Bool"
    IP = "Ip"


@dataclass(slots=True, frozen=True)
class ResourceAttribute:
    type: ResourceAttributeType
    value: str

    def to_api(self) -> JsonObject:
        attribute_type = self.type
        if attribute_type is ResourceAttributeType.BOOLEAN:
            normalized = self.value.lower()
            if normalized not in {"true", "false"}:
                raise ValueError(
                    "Boolean resource attribute value must be 'true' or 'false'"
                )
            val = normalized == "true"
            return {"type": attribute_type.value, "value": val}
        if attribute_type is ResourceAttributeType.NUMBER:
            try:
                val = int(self.value)
            except ValueError:
                raise ValueError(
                    "Long resource attribute value must be a signed integer"
                ) from None
            val = _validate_i64(val, field_name="Long resource attribute value")
            return {"type": attribute_type.value, "value": val}

        return {"type": attribute_type.value, "value": self.value}

    @classmethod
    def new(
        cls, value: str, type: ResourceAttributeType | None = None
    ) -> ResourceAttribute:
        """Create a new ResourceAttribute."""
        if type is None:
            type = ResourceAttributeType.STRING

        return cls(type=type, value=value)


class ContextAttributeObject(TypedDict):
    type: Literal["String", "Bool", "Long", "Ip", "Set"]
    value: JsonValue


ContextValue: TypeAlias = (
    ResourceAttribute
    | str
    | bool
    | int
    | list["ContextValue"]
    | ContextAttributeObject
)

_I64_MIN = -(2**63)
_I64_MAX = 2**63 - 1


def _validate_i64(value: int, *, field_name: str) -> int:
    if not _I64_MIN <= value <= _I64_MAX:
        raise ValueError(f"{field_name} must fit in a signed 64-bit integer")
    return value


def _raise_context_error(prefix: str, error: ValueError) -> NoReturn:
    message = str(error)
    separator = "" if message.startswith((" ", ".", "[")) else ": "
    raise ValueError(f"{prefix}{separator}{message}") from None


def _context_value_to_api(value: ContextValue | JsonValue) -> JsonObject:
    if isinstance(value, ResourceAttribute):
        return value.to_api()
    if isinstance(value, str):
        return {"type": "String", "value": value}
    if isinstance(value, bool):
        return {"type": "Bool", "value": value}
    if type(value) is int:
        return {
            "type": "Long",
            "value": _validate_i64(value, field_name="Long value"),
        }
    if isinstance(value, list):
        converted: JsonArray = []
        append = converted.append
        for index, item in enumerate(value):
            try:
                append(_context_value_to_api(item))
            except ValueError as error:
                _raise_context_error(f"[{index}]", error)
        return {
            "type": "Set",
            "value": converted,
        }
    if not isinstance(value, dict):
        raise ValueError(
            " must be a string, bool, int, list, or AttrValue object"
        )

    if len(value) != 2 or "type" not in value or "value" not in value:
        raise ValueError(" AttrValue object must contain exactly 'type' and 'value'")

    attr_type = value["type"]
    attr_value = value["value"]
    if not isinstance(attr_type, str):
        raise ValueError(" AttrValue type must be a string")
    if attr_type in {"String", "Ip"}:
        if not isinstance(attr_value, str):
            raise ValueError(f" {attr_type} value must be a string")
        return {"type": attr_type, "value": attr_value}
    if attr_type == "Bool":
        if not isinstance(attr_value, bool):
            raise ValueError(" Bool value must be a bool")
        return {"type": attr_type, "value": attr_value}
    if attr_type == "Long":
        if isinstance(attr_value, bool) or not isinstance(attr_value, int):
            raise ValueError(" Long value must be an integer")
        return {
            "type": attr_type,
            "value": _validate_i64(attr_value, field_name="Long value"),
        }
    if attr_type == "Set":
        if not isinstance(attr_value, list):
            raise ValueError(" Set value must be a list")
        converted = []
        append = converted.append
        for index, item in enumerate(attr_value):
            try:
                append(_context_value_to_api(item))
            except ValueError as error:
                _raise_context_error(f".value[{index}]", error)
        return {
            "type": attr_type,
            "value": converted,
        }
    raise ValueError(f" has unsupported AttrValue type {attr_type!r}")


def _context_to_api(context: dict[str, ContextValue]) -> JsonObject:
    result: JsonObject = {}
    for key, value in context.items():
        try:
            result[key] = _context_value_to_api(value)
        except ValueError as error:
            _raise_context_error(f"context[{key!r}]", error)
    return result


@dataclass(slots=True, frozen=True)
class Resource:
    kind: str
    id: str
    attrs: dict[str, ResourceAttribute] = field(default_factory=dict)

    def to_api(self) -> JsonObject:
        return {
            "kind": self.kind,
            "id": self.id,
            "attrs": {k: v.to_api() for k, v in self.attrs.items()},
        }

    @classmethod
    def new(
        cls,
        kind: str,
        id: str,
        attrs: dict[str, ResourceAttribute] | None = None,
    ) -> Resource:
        """Create a new Resource with kind and attributes."""
        return cls(kind=kind, id=id, attrs=attrs or {})


@dataclass(slots=True, frozen=True)
class Request:
    principal: Principal
    action: Action
    resource: Resource
    id: str | None = None
    context: dict[str, ContextValue] | None = None

    def to_api(self) -> JsonObject:
        # Principal: User already returns {"User": {...}}.
        # Group should be wrapped as {"Group": {...}} here.
        if isinstance(self.principal, User):
            principal_payload: JsonObject = {"User": self.principal.to_api()}
        else:
            principal_payload = {"Group": self.principal.to_api()}
        result: JsonObject = {
            "principal": principal_payload,
            "action": self.action.to_api(),
            "resource": self.resource.to_api(),
        }
        if self.id is not None:
            result["id"] = self.id
        if self.context is not None:
            result["context"] = _context_to_api(self.context)
        return result


def as_api(obj: Request | JsonObject) -> JsonObject:
    return obj.to_api() if isinstance(obj, Request) else obj


@dataclass(slots=True, frozen=True)
class AuthorizedResponseBrief:
    decision: Decision
    policy_id: str
    version: PolicyVersion

    def __post_init__(self) -> None:
        if self.decision is Decision.ALLOW:
            if not self.policy_id.strip():
                raise ValueError("Allow requires a nonblank policy ID")
        elif self.policy_id:
            raise ValueError("Deny requires an empty policy ID")

    @classmethod
    def from_api(cls, data: JsonObject) -> AuthorizedResponseBrief:
        return cls(
            decision=_decision_from_api(_expect_str(data.get("decision"), field_name="decision")),
            policy_id=_expect_str(data.get("policy_id"), field_name="policy_id"),
            version=PolicyVersion.from_api(_expect_dict(data.get("version"), field_name="version")),
        )

    def is_allowed(self) -> bool:
        return self.decision == Decision.ALLOW

    def is_denied(self) -> bool:
        return self.decision == Decision.DENY

    def version_hash(self) -> str:
        """Return the required policy version hash."""
        return self.version.hash

    def version_loaded_at(self) -> datetime:
        """Return the required policy load timestamp."""
        return self.version.loaded_at


@dataclass(slots=True, frozen=True)
class PermitPolicy:
    literal: str
    json: JsonObject
    cedar_id: str
    annotation_id: str | None = None

    @classmethod
    def from_api(cls, data: JsonObject) -> PermitPolicy:
        literal = _expect_str(data.get("literal"), field_name="policy literal")
        json_blob = _expect_dict(data.get("json"), field_name="policy json")
        annotation_id = _expect_optional_str(
            data.get("annotation_id"), field_name="annotation_id"
        )
        cedar_id = _expect_str(data["cedar_id"], field_name="cedar_id")
        if not literal or not cedar_id.strip():
            raise ValueError("permit policy requires a nonempty literal and Cedar ID")
        return cls(
            literal=literal,
            json=json_blob,
            annotation_id=annotation_id,
            cedar_id=cedar_id,
        )


@dataclass(slots=True, frozen=True)
class PolicyVersion:
    """Policy and label state; generation is local to one engine instance."""

    hash: str
    loaded_at: datetime
    label_set: str | None
    generation: int

    def __post_init__(self) -> None:
        if not self.hash.strip():
            raise ValueError("policy version requires a nonblank hash")
        generation = self.generation
        if type(generation) is not int or not 0 <= generation <= (1 << 64) - 1:
            raise ValueError("version generation must be an unsigned 64-bit integer")

    @classmethod
    def from_api(cls, data: JsonObject) -> PolicyVersion:
        if cls is PolicyVersion:
            return _policy_version_from_values(
                data["hash"], data["loaded_at"], data["label_set"], data["generation"]
            )
        # Subclasses may add mutable state; construct them without interning.
        return cls(
            hash=_expect_str(data["hash"], field_name="version hash"),
            loaded_at=_datetime_from_api(_expect_str(data["loaded_at"], field_name="version loaded_at")),
            label_set=_expect_optional_str(data["label_set"], field_name="version label_set"),
            generation=_expect_int(data["generation"], field_name="version generation"),
        )


def _parse_policy_version(
    hash_value: JsonValue,
    loaded_at: JsonValue,
    label_set: JsonValue,
    generation: JsonValue,
) -> PolicyVersion:
    """Validate each distinct immutable wire version once in a bounded typed cache.

    Typed keys distinguish bool from int. Every required field participates in
    the key; invalid or unhashable inputs never produce a cached version.
    """
    return PolicyVersion(
        _expect_str(hash_value, field_name="version hash"),
        _datetime_from_api(_expect_str(loaded_at, field_name="version loaded_at")),
        _expect_optional_str(label_set, field_name="version label_set"),
        _expect_int(generation, field_name="version generation"),
    )


# The wire boundary accepts arbitrary JSON: lru_cache rejects unhashable values,
# and the parser rejects invalid scalar values before any result can be cached.
_policy_version_from_values = cast(
    Callable[[JsonValue, JsonValue, JsonValue, JsonValue], PolicyVersion],
    lru_cache(maxsize=256, typed=True)(_parse_policy_version),
)


class PolicyMatchReason(str, enum.Enum):
    PRINCIPAL_EQ = "PrincipalEq"
    PRINCIPAL_IN = "PrincipalIn"
    PRINCIPAL_ANY = "PrincipalAny"
    PRINCIPAL_IS = "PrincipalIs"
    PRINCIPAL_IS_IN = "PrincipalIsIn"
    ACTION_EQ = "ActionEq"
    ACTION_IN = "ActionIn"
    ACTION_ANY = "ActionAny"
    RESOURCE_EQ = "ResourceEq"
    RESOURCE_IN = "ResourceIn"
    RESOURCE_ANY = "ResourceAny"
    RESOURCE_IS = "ResourceIs"
    RESOURCE_IS_IN = "ResourceIsIn"


_POLICY_MATCH_REASON_BY_VALUE = {reason.value: reason for reason in PolicyMatchReason}


def _policy_match_reason_from_api(value: JsonValue) -> PolicyMatchReason:
    reason = _expect_str(value, field_name="match reason")
    try:
        return _POLICY_MATCH_REASON_BY_VALUE[reason]
    except KeyError:
        return PolicyMatchReason(reason)


@dataclass(slots=True, frozen=True)
class PolicyMatch:
    cedar_id: str
    reasons: list[PolicyMatchReason]

    @classmethod
    def from_api(cls, data: JsonObject) -> PolicyMatch:
        reasons = _expect_list(data.get("reasons"), field_name="reasons")
        return cls(
            cedar_id=_expect_str(data.get("cedar_id"), field_name="cedar_id"),
            reasons=[_policy_match_reason_from_api(reason) for reason in reasons],
        )


@dataclass(slots=True, frozen=True)
class UserPolicies:
    user: str
    policies: list[JsonValue]
    matches: list[PolicyMatch]

    @classmethod
    def from_api(cls, data: JsonObject) -> UserPolicies:
        policies = _expect_list(data.get("policies"), field_name="policies")
        matches = _expect_list(data.get("matches"), field_name="matches")
        return cls(
            user=_expect_str(data.get("user"), field_name="user"),
            policies=policies,
            matches=[
                PolicyMatch.from_api(_expect_dict(match, field_name="policy match"))
                for match in matches
            ],
        )


@dataclass(slots=True, frozen=True)
class CoreVersion:
    version: str
    cedar: str

    @classmethod
    def from_api(cls, data: JsonObject) -> CoreVersion:
        return cls(
            version=_expect_str(data.get("version"), field_name="core version"),
            cedar=_expect_str(data.get("cedar"), field_name="core cedar"),
        )


@dataclass(slots=True, frozen=True)
class SchemaVersion:
    """Loaded schema revision; distinct from policy and label generations."""

    hash: str
    loaded_at: datetime

    def __post_init__(self) -> None:
        if not self.hash.strip():
            raise ValueError("schema version requires a nonblank hash")

    @classmethod
    def from_api(cls, data: JsonObject) -> SchemaVersion:
        return cls(
            hash=_expect_str(data["hash"], field_name="schema hash"),
            loaded_at=_datetime_from_api(
                _expect_str(data["loaded_at"], field_name="schema loaded_at")
            ),
        )


@dataclass(slots=True, frozen=True)
class VersionResponse:
    version: str
    core: CoreVersion
    policies: PolicyVersion
    schema: SchemaVersion | None = None

    @classmethod
    def from_api(cls, data: JsonObject) -> VersionResponse:
        schema_blob = data.get("schema")
        return cls(
            version=_expect_str(data.get("version"), field_name="version"),
            core=CoreVersion.from_api(_expect_dict(data.get("core"), field_name="core")),
            policies=PolicyVersion.from_api(
                _expect_dict(data.get("policies"), field_name="policies")
            ),
            schema=SchemaVersion.from_api(
                _expect_dict(schema_blob, field_name="schema")
            )
            if schema_blob is not None
            else None,
        )


@dataclass(slots=True, frozen=True)
class Metadata:
    timestamp: datetime
    sha256: str
    size: int
    source: JsonObject | None
    refresh_frequency: int | None
    entries: int
    content: str

    @classmethod
    def from_api(cls, data: JsonObject) -> Metadata:
        source_blob = data.get("source")
        refresh_frequency = data.get("refresh_frequency")
        return cls(
            timestamp=_datetime_from_api(
                _expect_str(data.get("timestamp"), field_name="timestamp")
            ),
            sha256=_expect_str(data.get("sha256"), field_name="sha256"),
            size=_expect_int(data.get("size"), field_name="size"),
            source=_expect_dict(source_blob, field_name="source")
            if source_blob is not None
            else None,
            refresh_frequency=_expect_int(
                refresh_frequency, field_name="refresh_frequency"
            )
            if refresh_frequency is not None
            else None,
            entries=_expect_int(data.get("entries"), field_name="entries"),
            content=_expect_str(data["content"], field_name="content"),
        )


@dataclass(slots=True, frozen=True)
class PolicyConfiguration:
    allow_upload: bool
    schema_validation_mode: str
    policies: Metadata
    labels: Metadata
    schema: Metadata

    @classmethod
    def from_api(cls, data: JsonObject) -> PolicyConfiguration:
        return cls(
            allow_upload=_expect_bool(data.get("allow_upload"), field_name="allow_upload"),
            schema_validation_mode=_expect_str(data.get("schema_validation_mode"), field_name="schema_validation_mode"),
            policies=Metadata.from_api(_expect_dict(data.get("policies"), field_name="policies")),
            labels=Metadata.from_api(_expect_dict(data.get("labels"), field_name="labels")),
            schema=Metadata.from_api(_expect_dict(data.get("schema"), field_name="schema")),
        )


@dataclass(slots=True, frozen=True)
class ParallelConfiguration:
    cpu_count: int
    workers: int
    rayon_threads: int
    par_threshold: int
    allow_parallel: bool

    @classmethod
    def from_api(cls, data: JsonObject) -> ParallelConfiguration:
        return cls(
            cpu_count=_expect_int(data.get("cpu_count"), field_name="cpu_count"),
            workers=_expect_int(data.get("workers"), field_name="workers"),
            rayon_threads=_expect_int(
                data.get("rayon_threads"), field_name="rayon_threads"
            ),
            par_threshold=_expect_int(
                data.get("par_threshold"), field_name="par_threshold"
            ),
            allow_parallel=_expect_bool(
                data.get("allow_parallel"), field_name="allow_parallel"
            ),
        )


@dataclass(slots=True, frozen=True)
class RequestLimits:
    max_context_bytes: int
    max_context_depth: int
    max_context_keys: int
    max_batch_size: int

    @classmethod
    def from_api(cls, data: JsonObject) -> RequestLimits:
        return cls(
            max_context_bytes=_expect_int(
                data.get("max_context_bytes"), field_name="max_context_bytes"
            ),
            max_context_depth=_expect_int(
                data.get("max_context_depth"), field_name="max_context_depth"
            ),
            max_context_keys=_expect_int(
                data.get("max_context_keys"), field_name="max_context_keys"
            ),
            max_batch_size=_expect_int(
                data.get("max_batch_size"), field_name="max_batch_size"
            ),
        )


@dataclass(slots=True, frozen=True)
class RequestContextStatus:
    supported: bool
    schema_backed: bool
    fallback_reason: str | None

    @classmethod
    def from_api(cls, data: JsonObject) -> RequestContextStatus:
        return cls(
            supported=_expect_bool(data.get("supported"), field_name="supported"),
            schema_backed=_expect_bool(
                data.get("schema_backed"), field_name="schema_backed"
            ),
            fallback_reason=_expect_optional_str(
                data.get("fallback_reason"), field_name="fallback_reason"
            ),
        )


@dataclass(slots=True, frozen=True)
class StatusResponse:
    policy_configuration: PolicyConfiguration
    parallel_configuration: ParallelConfiguration
    request_limits: RequestLimits
    request_context: RequestContextStatus

    @classmethod
    def from_api(cls, data: JsonObject) -> StatusResponse:
        return cls(
            policy_configuration=PolicyConfiguration.from_api(
                _expect_dict(
                    data.get("policy_configuration"), field_name="policy_configuration"
                )
            ),
            parallel_configuration=ParallelConfiguration.from_api(
                _expect_dict(
                    data.get("parallel_configuration"),
                    field_name="parallel_configuration",
                )
            ),
            request_limits=RequestLimits.from_api(
                _expect_dict(data.get("request_limits"), field_name="request_limits")
            ),
            request_context=RequestContextStatus.from_api(
                _expect_dict(data.get("request_context"), field_name="request_context")
            ),
        )


@dataclass(slots=True, frozen=True)
class AuthorizedResponseDetailed:
    # Either decision == Decision.DENY (empty policies list) or Decision.ALLOW with policies
    decision: Decision
    policies: list[PermitPolicy]
    version: PolicyVersion

    @classmethod
    def from_api(cls, data: JsonObject) -> AuthorizedResponseDetailed:
        decision = _decision_from_api(_expect_str(data.get("decision"), field_name="decision"))
        policies = _expect_list(data.get("policy"), field_name="policy")
        if (decision is Decision.ALLOW) != bool(policies):
            raise ValueError("Allow requires permit policies; Deny requires an empty array")
        return cls(
            decision=decision,
            policies=[PermitPolicy.from_api(_expect_dict(policy, field_name="policy")) for policy in policies],
            version=PolicyVersion.from_api(_expect_dict(data.get("version"), field_name="version")),
        )

    def is_allowed(self) -> bool:
        return self.decision == Decision.ALLOW

    def is_denied(self) -> bool:
        return self.decision == Decision.DENY

    def __iter__(self):
        """Iterate over matching policies."""
        return iter(self.policies)

    def __len__(self) -> int:
        """Return the number of matching policies."""
        return len(self.policies)

    def __getitem__(self, index: int) -> PermitPolicy:
        """Return a matching policy by index."""
        return self.policies[index]

    def version_hash(self) -> str:
        """Return the required policy version hash."""
        return self.version.hash

    def version_loaded_at(self) -> datetime:
        """Return the required policy load timestamp."""
        return self.version.loaded_at


# Generic type variables for authorization results and responses
ResultT = TypeVar(
    "ResultT", bound="AuthorizedResponseBrief | AuthorizedResponseDetailed"
)
T = TypeVar("T", bound="AuthorizeResultBrief | AuthorizeResultDetailed")


def _authorize_result_fields(
    data: JsonObject,
) -> tuple[int, str | None, str, str | None]:
    get = data.get
    index = _expect_int(get("index"), field_name="index")
    result_id_blob = get("id")
    result_id = (
        _expect_str(result_id_blob, field_name="id")
        if result_id_blob is not None
        else None
    )
    status = _expect_str(get("status"), field_name="status")
    if status == "success":
        if "result" not in data or "error" in data:
            raise ValueError("successful result requires a decision and no error")
        return index, result_id, status, None
    if status != "failed" or "result" in data or "error" not in data:
        raise ValueError("failed result requires an error and no decision")
    return index, result_id, status, _expect_str(get("error"), field_name="error")


@dataclass(slots=True, frozen=True)
class AuthorizeResultBase(Generic[ResultT]):
    """Base class for a single result from the authorize endpoint."""

    index: int
    id: str | None
    status: str
    result: ResultT | None = None
    error: str | None = None

    def __post_init__(self) -> None:
        if self.status == "success":
            if self.result is None or self.error is not None:
                raise ValueError("successful result requires a decision and no error")
        elif self.status != "failed" or self.result is not None or not isinstance(self.error, str):
            raise ValueError("failed result requires an error and no decision")

    def is_success(self) -> bool:
        """Check if this result is successful."""
        return self.status == "success"

    def is_failed(self) -> bool:
        """Check if this result failed."""
        return self.status == "failed"

    def get_decision(self) -> Decision | None:
        """Get the decision if successful, otherwise None."""
        return self.result.decision if self.result is not None else None

    def is_allowed(self) -> bool:
        """Check if the decision is Allow."""
        return self.result.is_allowed() if self.result is not None else False

    def is_denied(self) -> bool:
        """Check if the decision is Deny."""
        return self.result.is_denied() if self.result is not None else False

    def version_hash(self) -> str | None:
        """Return the policy version hash for a successful result."""
        return self.result.version_hash() if self.result is not None else None

    def version_loaded_at(self) -> datetime | None:
        """Return the policy load timestamp for a successful result."""
        return self.result.version_loaded_at() if self.result is not None else None


@dataclass(slots=True, frozen=True)
class AuthorizeResultBrief(AuthorizeResultBase[AuthorizedResponseBrief]):
    """A single result from the authorize endpoint (brief detail level)."""

    @classmethod
    def from_api(cls, data: JsonObject) -> AuthorizeResultBrief:
        index, result_id, status, error = _authorize_result_fields(data)

        result = None
        if status == "success":
            result_blob = _expect_dict(data.get("result"), field_name="result")
            result = AuthorizedResponseBrief.from_api(result_blob)

        if cls is AuthorizeResultBrief:
            return cls(index, result_id, status, result, error)
        return cls(index=index, id=result_id, status=status, result=result, error=error)


@dataclass(slots=True, frozen=True)
class AuthorizeResultDetailed(AuthorizeResultBase[AuthorizedResponseDetailed]):
    """A single result from the authorize endpoint (detailed level)."""

    @classmethod
    def from_api(cls, data: JsonObject) -> AuthorizeResultDetailed:
        index, result_id, status, error = _authorize_result_fields(data)

        result = None
        if status == "success":
            result_blob = _expect_dict(data.get("result"), field_name="result")
            result = AuthorizedResponseDetailed.from_api(result_blob)

        if cls is AuthorizeResultDetailed:
            return cls(index, result_id, status, result, error)
        return cls(index=index, id=result_id, status=status, result=result, error=error)

    @property
    def policies(self) -> list[PermitPolicy]:
        """Return matching policies. Empty list for failed or Deny results."""
        return self.result.policies if self.result is not None else []

    def __iter__(self):
        """Iterate over matching policies."""
        return iter(self.policies)

    def __len__(self) -> int:
        """Return the number of matching policies."""
        return len(self.policies)

    def __getitem__(self, index: int) -> PermitPolicy:
        """Return a matching policy by index."""
        return self.policies[index]


@dataclass(slots=True, frozen=True)
class AuthorizeResponseBase(Generic[T]):
    """Base class for batch responses from the authorize endpoint."""

    results: list[T]
    version: PolicyVersion
    successful: int
    failed: int

    def __post_init__(self) -> None:
        successful = 0
        for index, item in enumerate(self.results):
            if item.index != index:
                raise ValueError("batch result indices must match their positions")
            if item.status == "success":
                result = item.result
                if result is None or item.error is not None:
                    raise ValueError("successful result requires a decision and no error")
                if result.version is not self.version and result.version != self.version:
                    raise ValueError("batch and item policy versions must match")
                successful += 1
            elif item.status != "failed" or item.result is not None or item.error is None:
                raise ValueError("failed result requires an error and no decision")
        if self.successful != successful or self.failed != len(self.results) - successful:
            raise ValueError("batch result counts must match the returned results")

    def __iter__(self):
        """Iterate over results."""
        return iter(self.results)

    def __len__(self):
        """Return the number of results."""
        return len(self.results)

    def __getitem__(self, index: int) -> T:
        """Get result by index."""
        return self.results[index]

    def validate_requests(self, requests: list[JsonObject]) -> None:
        """Require exactly one corresponding result for every submitted request."""
        if len(self.results) != len(requests):
            raise ValueError("response result count differs from the submitted batch")
        for item, request in zip(self.results, requests, strict=True):
            if item.id != request.get("id"):
                raise ValueError("response result ID differs from the submitted request")

    def get_by_id(self, request_id: str) -> T | None:
        """Get result by client-provided request ID."""
        for result in self.results:
            if result.id == request_id:
                return result
        return None

    def denied_count(self) -> int:
        """Return the number of denied results."""
        return sum(
            1
            for result in self.results
            if result.status == "success"
            and result.result is not None
            and result.result.decision is Decision.DENY
        )

    def allowed_count(self) -> int:
        """Return the number of allowed results."""
        return sum(
            1
            for result in self.results
            if result.status == "success"
            and result.result is not None
            and result.result.decision is Decision.ALLOW
        )

    def all_allowed(self) -> bool:
        """Require a nonempty batch in which every result succeeded and allowed."""
        return bool(self.results) and all(
            result.status == "success"
            and result.result is not None
            and result.result.decision is Decision.ALLOW
            for result in self.results
        )


def _batch_payload(data: JsonObject) -> tuple[JsonArray, int, int]:
    """Reject impossible counts before building decision and policy objects."""
    results = _expect_list(data.get("results"), field_name="results")
    successful = _expect_int(data.get("successful"), field_name="successful")
    failed = _expect_int(data.get("failed"), field_name="failed")
    if successful < 0 or failed < 0 or successful + failed != len(results):
        raise ValueError("batch result counts must match the returned results")
    return results, successful, failed


@dataclass(slots=True, frozen=True)
class AuthorizeResponseBrief(AuthorizeResponseBase[AuthorizeResultBrief]):
    """Batch response from the authorize endpoint (brief detail level)."""

    @classmethod
    def from_api(cls, data: JsonObject) -> AuthorizeResponseBrief:
        results_blob, successful, failed = _batch_payload(data)
        results = [
            AuthorizeResultBrief.from_api(_expect_dict(entry, field_name="result entry"))
            for entry in results_blob
        ]
        version = PolicyVersion.from_api(_expect_dict(data.get("version"), field_name="version"))
        return cls(
            results=results, version=version, successful=successful, failed=failed
        )


@dataclass(slots=True, frozen=True)
class AuthorizeResponseDetailed(AuthorizeResponseBase[AuthorizeResultDetailed]):
    """Batch response from the authorize endpoint (detailed level)."""

    @classmethod
    def from_api(cls, data: JsonObject) -> AuthorizeResponseDetailed:
        results_blob, successful, failed = _batch_payload(data)
        results = [
            AuthorizeResultDetailed.from_api(_expect_dict(entry, field_name="result entry"))
            for entry in results_blob
        ]
        version = PolicyVersion.from_api(_expect_dict(data.get("version"), field_name="version"))
        return cls(
            results=results, version=version, successful=successful, failed=failed
        )
