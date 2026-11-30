"""GraphQL client for the Vega detection, skill, memory and label APIs.

Authenticates via `login_machine` -> JWT, executes the mutations and queries, and retries transient transport errors via tenacity. GraphQL-level
errors (TransportQueryError) are user-visible and never retried.
"""

from __future__ import annotations

from typing import Any

import requests
from gql import Client, gql
from gql.transport.exceptions import (
    TransportError,
    TransportQueryError,
    TransportServerError,
)
from gql.transport.requests import RequestsHTTPTransport
from tenacity import (
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

from .utils import chunks

DEFAULT_TENANT_URL = "https://app.vega.io"
DEFAULT_TIMEOUT_S = 60
MAX_RETRIES = 3
RETRY_BASE_DELAY_S = 1.0
MAX_ERROR_TEXT_CHARS = 500
MAX_PAGES = 1000  # pagination loop safety; >100k objects is implausible
# Server caps, not preferences: a larger page fails the request.
DETECTION_PAGE_SIZE = 100
MEMORY_PAGE_SIZE = 500
SKILL_PAGE_SIZE = 100
LIBRARY_LOOKUP_BATCH = 50

ACCESS_DENIED = "ACCESS_DENIED"
MEMORY_LIMIT_REACHED = "MEMORY_LIMIT_REACHED"
LABELS_LABEL_NOT_FOUND = "LABELS_LABEL_NOT_FOUND"

_MEMORY_FRAGMENT = """
fragment MemoryFields on MemoryInfo {
  id
  vegaMemoryId
  title
  description
  content
  status
  enabled
  expiresAt
  entities { type value }
  labels { id name }
}
"""

_SKILL_RESULT_FRAGMENT = """
fragment SkillResultFields on SkillResult {
  name
  status
  errors { code message field }
  skill { id externalId }
}
"""


_ERROR_HINTS: dict[str, str] = {
    MEMORY_LIMIT_REACHED: (
        "the tenant would pass its cap on active memories, which also counts "
        "the memories written in the UI and learned by Vega"
    ),
    LABELS_LABEL_NOT_FOUND: (
        "a label in the file was deleted from the tenant during the run; "
        "re-run the sync"
    ),
}


# A permission named in an access-denied hint: one name, or several the call
# needs together.
Permission = str | tuple[str, ...]

MODIFY_LABELS_MAX = 100  # modifyObjectLabels objectIds cap per call

class VegaAPIError(RuntimeError):
    def __init__(
        self,
        message: str,
        errors: list[dict[str, Any]] | None = None,
        permission: Permission | None = None,
    ) -> None:
        self.errors = errors or []
        hints = [_ERROR_HINTS[c] for c in sorted(self.codes) if c in _ERROR_HINTS]
        if permission and ACCESS_DENIED in self.codes:
            names = (permission,) if isinstance(permission, str) else tuple(permission)
            noun = "permission" if len(names) == 1 else "permissions"
            hints.append(f"the access key needs the {' and '.join(names)} {noun}")
        super().__init__("; ".join([message, *hints]))

    @property
    def codes(self) -> frozenset[str]:
        raw = (
            (e.get("extensions") or {}).get("error_code_name")
            for e in self.errors
            if isinstance(e, dict)
        )
        return frozenset(code for code in raw if isinstance(code, str))


def _retriable(exc: BaseException) -> bool:
    if isinstance(exc, TransportServerError):
        return True
    if isinstance(exc, requests.exceptions.RequestException):
        return True
    # Generic transport hiccup. GraphQL-level errors (TransportQueryError)
    # are user-visible and not retriable.
    return isinstance(exc, TransportError) and not isinstance(
        exc, TransportQueryError
    )


_retry_transient = retry(
    retry=retry_if_exception(_retriable),
    wait=wait_exponential(
        multiplier=RETRY_BASE_DELAY_S, min=RETRY_BASE_DELAY_S, max=10
    ),
    stop=stop_after_attempt(MAX_RETRIES),
    reraise=True,
)


class VegaClient:
    def __init__(
        self,
        tenant_url: str = DEFAULT_TENANT_URL,
        jwt: str | None = None,
        timeout: int = DEFAULT_TIMEOUT_S,
        access_key_id: str | None = None,
        scope_id: str | None = None,
    ) -> None:
        self.tenant_url = tenant_url.rstrip("/")
        self.timeout = timeout
        self._jwt = jwt
        self._access_key_id = access_key_id
        self._scope_id = scope_id
        self._client: Client | None = None
        if jwt:
            self._build_client(jwt)

    @classmethod
    def login(
        cls,
        access_key: str,
        tenant_url: str = DEFAULT_TENANT_URL,
        timeout: int = DEFAULT_TIMEOUT_S,
        access_key_id: str | None = None,
        scope_id: str | None = None,
    ) -> "VegaClient":
        url = f"{tenant_url.rstrip('/')}/api/v1/login_machine"
        # The key exchange is an unauthenticated route: it takes the key alone
        # and neither the key-id nor the scope header is read here. Both are
        # attached to the GraphQL transport instead - see _build_client.
        response = requests.post(
            url,
            json={"access_key": access_key},
            timeout=timeout,
        )
        if response.status_code != 200:
            raise RuntimeError(
                f"login_machine failed: {response.status_code} "
                f"{response.text[:MAX_ERROR_TEXT_CHARS]}"
            )
        try:
            body = response.json()
        except ValueError as e:
            raise RuntimeError(
                f"login_machine response was not JSON: {e}; "
                f"body={response.text[:MAX_ERROR_TEXT_CHARS]!r}"
            ) from e
        jwt = body.get("session_jwt")
        if not jwt:
            raise RuntimeError("login_machine response missing session_jwt")
        return cls(
            tenant_url=tenant_url,
            jwt=jwt,
            timeout=timeout,
            access_key_id=access_key_id,
            scope_id=scope_id,
        )

    def _build_client(self, jwt: str) -> None:
        headers = {"Jwtsessiontoken": jwt}
        # The principal behind this JWT is the access key itself, so the
        # gateway applies its key-id check to every call made with it: keys
        # created on or after 2026-06-18 get HTTP 400 unless X-Vega-Key-Id
        # carries the key's own id. Older keys are grandfathered, which is the
        # only reason this is optional.
        if self._access_key_id:
            headers["X-Vega-Key-Id"] = self._access_key_id
        # On ABAC-enabled tenants, a key bound to more than one scope must
        # pick one per request or every query is rejected with 403.
        if self._scope_id:
            headers["X-Vega-Scope"] = self._scope_id
        transport = RequestsHTTPTransport(
            url=f"{self.tenant_url}/api/v1/query",
            headers=headers,
            timeout=self.timeout,
            retries=MAX_RETRIES,  # transport-level retry on connection errors
        )
        self._client = Client(
            transport=transport, fetch_schema_from_transport=False
        )
        self._jwt = jwt

    @staticmethod
    @_retry_transient
    def _execute_raw(
        client: Client, query_str: str, variables: dict[str, Any]
    ) -> dict[str, Any]:
        return client.execute(gql(query_str), variable_values=variables)

    def _execute(
        self,
        query_str: str,
        variables: dict[str, Any],
        permission: Permission | None = None,
    ) -> dict[str, Any]:
        if self._client is None:
            raise RuntimeError(
                "VegaClient not authenticated. Use VegaClient.login(...)."
            )
        try:
            return self._execute_raw(self._client, query_str, variables)
        except TransportQueryError as e:
            raise VegaAPIError(
                f"GraphQL errors: {e.errors}", e.errors, permission
            ) from e
        except (TransportError, requests.exceptions.RequestException) as e:
            raise VegaAPIError(
                f"GraphQL request failed: {type(e).__name__}: "
                f"{str(e)[:MAX_ERROR_TEXT_CHARS]}"
            ) from e

    def _paginate(
        self,
        query: str,
        root: str,
        items_key: str,
        variables: dict[str, Any],
        page_size: int,
        permission: Permission | None = None,
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        offset = 0
        for _ in range(MAX_PAGES):
            page = self._execute(
                query,
                {**variables, "limit": page_size, "offset": offset},
                permission,
            )[root]
            items.extend(page[items_key])
            offset += len(page[items_key])
            if offset >= page["total"] or not page[items_key]:
                return items
        raise VegaAPIError(
            f"{root} pagination exceeded {MAX_PAGES} pages "
            f"(over {MAX_PAGES * page_size} items); something is off"
        )

    def get_detections(self) -> list[dict[str, Any]]:
        query = """
        query GetDetections($limit: Int!, $offset: Int!) {
          getDetections(limit: $limit, offset: $offset) {
            detections {
              id
              externalId
              name
              severity
              state
              mode
              frequencyCron
              lookBackSeconds
              mitreTactics
              mitreTechniques
              logicDescription
              attackScenario
              references
              deduplicationFields
              deduplicationWindowSeconds
              groupingField
              groupingThreshold
              actorFields
              targetFields
              skills { id }
              labels { id name }
              isAlwaysEscalatedToIncident
              webhookIds
              createdBy { principalType }
              cells { name type query trigger instructions skillIds }
            }
            total
          }
        }
        """
        return self._paginate(
            query, "getDetections", "detections", {}, DETECTION_PAGE_SIZE
        )

    def create_detections(
        self, detections: list[dict[str, Any]]
    ) -> dict[str, Any]:
        query = """
        mutation CreateDetections($input: CreateDetectionsInput!) {
          createDetections(input: $input) {
            results {
              name
              status
              errors { message field }
              detection { id externalId createdBy { principalType } }
            }
            summary { requested valid invalid committed }
          }
        }
        """
        return self._execute(query, {"input": {"detections": detections}})[
            "createDetections"
        ]

    def update_detections(
        self, detections: list[dict[str, Any]]
    ) -> dict[str, Any]:
        query = """
        mutation UpdateDetections($input: UpdateDetectionsInput!) {
          updateDetections(input: $input) {
            results {
              name
              status
              errors { message field }
              detection { id externalId }
            }
            summary { requested valid invalid committed }
          }
        }
        """
        return self._execute(query, {"input": {"detections": detections}})[
            "updateDetections"
        ]

    def set_detections_state(
        self, detection_ids: list[str], state: str
    ) -> dict[str, Any]:
        query = """
        mutation SetDetectionsState($input: SetDetectionsStateInput!) {
          setDetectionsState(input: $input) { ids }
        }
        """
        return self._execute(
            query, {"input": {"ids": detection_ids, "state": state}}
        )["setDetectionsState"]

    def set_library_detections_state(
        self, library_detection_ids: list[str], state: str
    ) -> dict[str, Any]:
        query = """
        mutation SetLibraryDetectionsState($input: SetLibraryDetectionsStateInput!) {
          setLibraryDetectionsState(input: $input) {
            results {
              libraryDetectionId
              status
              detection { id externalId state }
            }
            userErrors { code message path }
          }
        }
        """
        return self._execute(
            query,
            {"input": {"libraryDetectionIds": library_detection_ids, "state": state}},
        )["setLibraryDetectionsState"]

    def existing_library_detection_ids(
        self, ids: list[str]
    ) -> tuple[set[str], dict[str, str]]:
        found: set[str] = set()
        failed: dict[str, str] = {}
        for batch in chunks(ids, LIBRARY_LOOKUP_BATCH):
            # One aliased request per batch: a lookup per file would spend the
            # tenant's rate limit on the first sync of a large library repo.
            params = ", ".join(f"$i{n}: ID!" for n in range(len(batch)))
            fields = " ".join(
                f"d{n}: getLibraryDetection(id: $i{n}) {{ id }}"
                for n in range(len(batch))
            )
            try:
                data = self._execute(
                    f"query GetLibraryDetections({params}) {{ {fields} }}",
                    {f"i{n}": i for n, i in enumerate(batch)},
                )
            except VegaAPIError as e:
                failed |= dict.fromkeys(batch, str(e))
                continue
            found |= {d["id"] for d in data.values() if d}
        return found, failed

    def delete_detection(self, detection_id: str) -> dict[str, Any]:
        query = """
        mutation DeleteDetection($input: DeleteDetectionInput!) {
          deleteDetection(input: $input) { deletedDetectionId }
        }
        """
        return self._execute(
            query, {"input": {"detectionInstanceId": detection_id}}
        )["deleteDetection"]

    def get_memories(self) -> list[dict[str, Any]]:
        query = """
        query GetMemories(
          $sortBy: MemorySortFieldPublic!
          $sortOrder: SortOrderPublic!
          $limit: Int!
          $offset: Int!
        ) {
          getMemories(
            sortBy: $sortBy
            sortOrder: $sortOrder
            limit: $limit
            offset: $offset
          ) {
            memories { ...MemoryFields }
            total
          }
        }
        """ + _MEMORY_FRAGMENT
        return self._paginate(
            query,
            "getMemories",
            "memories",
            {"sortBy": "UPDATED_AT", "sortOrder": "DESC"},
            MEMORY_PAGE_SIZE,
            "AgentsRead",
        )

    def create_memory(self, memory: dict[str, Any]) -> dict[str, Any]:
        query = """
        mutation CreateMemory($input: CreateMemoryPublicInput!) {
          createMemoryPublic(input: $input) { ...MemoryFields }
        }
        """ + _MEMORY_FRAGMENT
        return self._execute(query, {"input": memory}, "AgentsWrite")[
            "createMemoryPublic"
        ]

    def update_memory(self, memory: dict[str, Any]) -> dict[str, Any]:
        query = """
        mutation UpdateMemory($input: UpdateMemoryPublicInput!) {
          updateMemoryPublic(input: $input) { ...MemoryFields }
        }
        """ + _MEMORY_FRAGMENT
        return self._execute(query, {"input": memory}, "AgentsWrite")[
            "updateMemoryPublic"
        ]

    def delete_memory(self, memory_id: str) -> dict[str, Any]:
        query = """
        mutation DeleteMemory($input: DeleteMemoryPublicInput!) {
          deleteMemoryPublic(input: $input) { deletedMemoryId }
        }
        """
        return self._execute(
            query, {"input": {"id": memory_id}}, "AgentsWrite"
        )["deleteMemoryPublic"]

    def list_labels(self) -> list[dict[str, Any]]:
        query = """
        query ListLabels {
          listLabels { id name }
        }
        """
        return self._execute(query, {}, "LabelsRead")["listLabels"]

    def attach_detection_labels(
        self, detection_ids: list[str], label_ids: list[str]
    ) -> dict[str, Any]:
        return self._attach_labels("DETECTION_INSTANCE", detection_ids, label_ids, "LabelsWrite")

    def attach_skill_labels(
        self, skill_ids: list[str], label_ids: list[str]
    ) -> dict[str, Any]:
        # A tenant's own skill is a notebook cell, labelled as AGENTIC;
        # LIBRARY_SKILL is only Vega's library skills.
        return self._attach_labels(
            "AGENTIC", skill_ids, label_ids, ("AgentsWrite", "LabelsWrite")
        )

    def _attach_labels(
        self,
        object_type: str,
        object_ids: list[str],
        label_ids: list[str],
        permission: Permission,
    ) -> dict[str, Any]:
        query = """
        mutation AttachLabels($input: ModifyObjectLabelsInput!) {
          modifyObjectLabels(input: $input) { objectIds }
        }
        """
        variables = {
            "input": {
                "objectIds": object_ids,
                "objectType": object_type,
                "labelIds": label_ids,
                "action": "ATTACH",
            }
        }
        return self._execute(query, variables, permission)["modifyObjectLabels"]

    def create_label(self, name: str, color: str) -> dict[str, Any]:
        query = """
        mutation CreateLabel($input: CreateLabelPublicInput!) {
          createLabelPublic(input: $input) { id name }
        }
        """
        return self._execute(
            query, {"input": {"name": name, "color": color}}, "LabelsWrite"
        )["createLabelPublic"]

    def get_skills(self) -> list[dict[str, Any]]:
        query = """
        query GetSkills($limit: Int!, $offset: Int!) {
          getSkills(limit: $limit, offset: $offset) {
            skills {
              id
              externalId
              name
              description
              type
              instructions
              readOnly
            }
            total
          }
        }
        """
        return self._paginate(
            query, "getSkills", "skills", {}, SKILL_PAGE_SIZE, "QueryRead"
        )

    def create_skills(self, skills: list[dict[str, Any]]) -> dict[str, Any]:
        query = """
        mutation CreateSkills($input: CreateSkillsInput!) {
          createSkills(input: $input) {
            results { ...SkillResultFields }
            summary { requested succeeded failed }
          }
        }
        """ + _SKILL_RESULT_FRAGMENT
        return self._execute(
            query, {"input": {"skills": skills}}, "AgentsWrite"
        )["createSkills"]

    def update_skills(self, skills: list[dict[str, Any]]) -> dict[str, Any]:
        query = """
        mutation UpdateSkills($input: UpdateSkillsInput!) {
          updateSkills(input: $input) {
            results { ...SkillResultFields }
            summary { requested succeeded failed }
          }
        }
        """ + _SKILL_RESULT_FRAGMENT
        return self._execute(
            query, {"input": {"skills": skills}}, "AgentsWrite"
        )["updateSkills"]

    def delete_skills(self, skill_ids: list[str]) -> dict[str, Any]:
        query = """
        mutation DeleteSkills($input: DeleteSkillsInput!) {
          deleteSkills(input: $input) {
            results { id status errors { code message field } }
            summary { requested succeeded failed }
          }
        }
        """
        return self._execute(
            query, {"input": {"ids": skill_ids}}, "AgentsWrite"
        )["deleteSkills"]
