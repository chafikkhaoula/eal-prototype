import json
import os
import subprocess
import time
from itertools import combinations
from typing import Any, Callable

from app.core.config import settings


class FabricClient:
    """
    Fabric client abstraction.

    The current backend uses the Fabric peer CLI. A persistent Fabric
    Gateway implementation can later replace this backend without changing
    the public consent, receipt, and timeline functions below.
    """

    def __init__(self) -> None:
        self.channel = settings.FABRIC_CHANNEL
        self.chaincode = settings.FABRIC_CHAINCODE
        self.orderer_address = settings.FABRIC_ORDERER_ADDRESS
        self.orderer_tls_hostname = settings.FABRIC_ORDERER_TLS_HOSTNAME
        self.orderer_ca = settings.FABRIC_ORDERER_CA

    @staticmethod
    def _split_csv(value: str) -> list[str]:
        return [
            item.strip()
            for item in value.split(",")
            if item.strip()
        ]

    def _peer_env(
        self,
        peer_address: str | None = None,
        peer_tls_cert: str | None = None,
    ) -> dict[str, str]:
        env = os.environ.copy()

        env["PATH"] = f"/fabric/bin:{env.get('PATH', '')}"
        env["FABRIC_CFG_PATH"] = settings.FABRIC_CFG_PATH
        env["CORE_PEER_TLS_ENABLED"] = (
            "true" if settings.FABRIC_TLS_ENABLED else "false"
        )
        env["CORE_PEER_LOCALMSPID"] = settings.FABRIC_MSP_ID
        env["CORE_PEER_TLS_ROOTCERT_FILE"] = (
            peer_tls_cert
            or settings.FABRIC_PEER_TLS_ROOTCERT_FILE
        )
        env["CORE_PEER_MSPCONFIGPATH"] = (
            settings.FABRIC_ADMIN_MSP
        )
        env["CORE_PEER_ADDRESS"] = (
            peer_address
            or settings.FABRIC_PEER_ADDRESS
        )

        return env

    def _run_peer_command(
        self,
        args: list[str],
        timeout: int = 120,
        peer_address: str | None = None,
        peer_tls_cert: str | None = None,
    ) -> str:
        result = subprocess.run(
            args,
            env=self._peer_env(
                peer_address=peer_address,
                peer_tls_cert=peer_tls_cert,
            ),
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        if result.returncode != 0:
            raise RuntimeError(
                result.stderr.strip()
                or result.stdout.strip()
                or "peer command failed"
            )

        return result.stdout.strip()

    def _endorsing_peer_pairs(
        self,
    ) -> list[tuple[str, str]]:
        peer_addresses = self._split_csv(
            settings.FABRIC_ENDORSING_PEERS
        )
        tls_certs = self._split_csv(
            settings.FABRIC_ENDORSING_TLS_CERTS
        )

        if len(peer_addresses) != len(tls_certs):
            raise RuntimeError(
                "FABRIC_ENDORSING_PEERS and "
                "FABRIC_ENDORSING_TLS_CERTS must have "
                "the same number of entries"
            )

        peer_pairs = list(
            zip(peer_addresses, tls_certs)
        )

        required = (
            settings.FABRIC_REQUIRED_ENDORSERS
        )

        if required < 1:
            raise RuntimeError(
                "FABRIC_REQUIRED_ENDORSERS must be "
                "at least 1"
            )

        if required > len(peer_pairs):
            raise RuntimeError(
                "FABRIC_REQUIRED_ENDORSERS exceeds "
                "the configured endorsing peers"
            )

        return peer_pairs

    @staticmethod
    def _invoke_peer_args(
        peer_pairs: tuple[
            tuple[str, str],
            ...
        ],
    ) -> list[str]:
        args: list[str] = []

        for address, cert in peer_pairs:
            args.extend(
                [
                    "--peerAddresses",
                    address,
                    "--tlsRootCertFiles",
                    cert,
                ]
            )

        return args

    @staticmethod
    def _is_pre_submission_connectivity_error(
        message: str,
    ) -> bool:
        normalized = message.lower()

        return (
            "error getting endorser client for invoke"
            in normalized
            or (
                "endorser client failed to connect"
                in normalized
                and "failed to create new connection"
                in normalized
            )
        )

    @staticmethod
    def _is_query_connectivity_error(
        message: str,
    ) -> bool:
        normalized = message.lower()

        indicators = (
            "error getting endorser client for query",
            "endorser client failed to connect",
            "failed to create new connection",
            "context deadline exceeded",
            "client tls handshake failed",
            "connection refused",
            "no such host",
        )

        return any(
            indicator in normalized
            for indicator in indicators
        )

    @staticmethod
    def _clean_query_output(output: str) -> str:
        if output.startswith("Query Result:"):
            output = output.split(
                "Query Result:",
                1,
            )[1].strip()

        return output.strip()

    def wait_for_json_query(
        self,
        function_name: str,
        arguments: list[str],
        predicate: Callable[[Any], bool],
        description: str,
        timeout: float = 45.0,
        poll_interval: float = 0.5,
    ) -> Any:
        deadline = time.monotonic() + timeout
        last_error: RuntimeError | None = None

        while True:
            try:
                output = self.query(
                    function_name,
                    arguments,
                )

                if output:
                    value = json.loads(output)

                    if predicate(value):
                        return value
            except RuntimeError as exc:
                message = str(exc).lower()

                retryable = (
                    "does not exist" in message
                    or "not found" in message
                    or (
                        "all configured query peers failed"
                        in message
                    )
                )

                if not retryable:
                    raise

                last_error = exc

            if time.monotonic() >= deadline:
                break

            time.sleep(poll_interval)

        raise RuntimeError(
            "Fabric transaction was submitted, but "
            "the expected committed state was not "
            f"observed within {timeout:.1f}s: "
            f"{description}; last_error={last_error}"
        ) from last_error

    def invoke(
        self,
        function_name: str,
        arguments: list[str],
        timeout: int = 180,
        *,
        wait_for_event: bool = False,
    ) -> str:
        ctor = json.dumps(
            {
                "function": function_name,
                "Args": arguments,
            },
            separators=(",", ":"),
        )

        peer_pairs = (
            self._endorsing_peer_pairs()
        )
        required_endorsers = (
            settings.FABRIC_REQUIRED_ENDORSERS
        )

        attempted_subsets: list[list[str]] = []
        last_connectivity_error: (
            RuntimeError | None
        ) = None

        for selected_pairs in combinations(
            peer_pairs,
            required_endorsers,
        ):
            attempted_subsets.append(
                [
                    address
                    for address, _ in selected_pairs
                ]
            )

            args = [
                "peer",
                "chaincode",
                "invoke",
                "-o",
                self.orderer_address,
                "--ordererTLSHostnameOverride",
                self.orderer_tls_hostname,
                "--tls",
                "--cafile",
                self.orderer_ca,
                "-C",
                self.channel,
                "-n",
                self.chaincode,
                *self._invoke_peer_args(
                    selected_pairs
                ),
                "-c",
                ctor,
                *(["--waitForEvent", "--waitForEventTimeout", "45s"] if wait_for_event else []),
            ]

            try:
                return self._run_peer_command(
                    args,
                    timeout=timeout,
                )
            except RuntimeError as exc:
                if not (
                    self
                    ._is_pre_submission_connectivity_error(
                        str(exc)
                    )
                ):
                    raise

                last_connectivity_error = exc

        raise RuntimeError(
            "All eligible endorsement subsets "
            "failed before transaction submission. "
            f"attempted_subsets={attempted_subsets}; "
            f"last_error={last_connectivity_error}"
        ) from last_connectivity_error

    def query(
        self,
        function_name: str,
        arguments: list[str],
    ) -> str:
        ctor = json.dumps(
            {
                "Args": [
                    function_name,
                    *arguments,
                ],
            },
            separators=(",", ":"),
        )

        args = [
            "peer",
            "chaincode",
            "query",
            "-C",
            self.channel,
            "-n",
            self.chaincode,
            "-c",
            ctor,
        ]

        attempted_peers: list[str] = []
        last_connectivity_error: (
            RuntimeError | None
        ) = None

        for peer_address, peer_tls_cert in (
            self._endorsing_peer_pairs()
        ):
            attempted_peers.append(peer_address)

            try:
                output = self._run_peer_command(
                    args,
                    peer_address=peer_address,
                    peer_tls_cert=peer_tls_cert,
                )

                return self._clean_query_output(
                    output
                )
            except RuntimeError as exc:
                if not (
                    self._is_query_connectivity_error(
                        str(exc)
                    )
                ):
                    raise

                last_connectivity_error = exc

        raise RuntimeError(
            "All configured query peers failed "
            "with connectivity errors. "
            f"attempted_peers={attempted_peers}; "
            f"last_error={last_connectivity_error}"
        ) from last_connectivity_error


fabric_client = FabricClient()


def _fabric_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value

    return str(value).strip().lower() == "true"


def _normalized_string_list(
    values: Any,
) -> list[str]:
    if not isinstance(values, list):
        return []

    return sorted(
        str(value)
        for value in values
    )


def _consent_policy_matches(
    stored: Any,
    expected: dict[str, Any],
) -> bool:
    if not isinstance(stored, dict):
        return False

    return (
        str(stored.get("patientPseudoId", ""))
        == str(expected["patientPseudoId"])
        and _normalized_string_list(
            stored.get("allowedOrgs", [])
        )
        == _normalized_string_list(
            expected["allowedOrgs"]
        )
        and _normalized_string_list(
            stored.get("resourceTypes", [])
        )
        == _normalized_string_list(
            expected["resourceTypes"]
        )
        and str(stored.get("purpose", ""))
        == str(expected["purpose"])
        and _fabric_bool(stored.get("enabled"))
        == bool(expected.get("enabled", True))
        and str(stored.get("validFrom") or "")
        == str(expected.get("validFrom") or "")
        and str(stored.get("validUntil") or "")
        == str(expected.get("validUntil") or "")
        and str(stored.get("updatedAt") or "")
        == str(expected["updatedAt"])
    )


def receipt_content_matches(stored, expected):
    if not isinstance(stored,dict) or not stored.get("txId"):
        return False
    for key,value in expected.items():
        target = "docType" if key == "receiptType" else key
        if key in {"validFrom","validUntil"}:
            value = value or ""
        if stored.get(target) != value:
            return False
    return True


def create_receipt(
    receipt: dict[str, Any],
) -> dict:
    invoke_output = fabric_client.invoke(
        "CreateReceipt",
        [
            receipt["id"],
            receipt["patientPseudoId"],
            receipt["eventType"],
            receipt.get("bundleCID", ""),
            receipt.get("fileCID", ""),
            receipt.get("decision", ""),
            receipt.get("requestOrg", ""),
            receipt.get("resourceType", ""),
            receipt.get("purpose", ""),
            receipt["policyVersion"],
            receipt["profileVersion"],
            (
                "true"
                if receipt["validationPassed"]
                else "false"
            ),
            receipt["txTimestamp"],
        ],
    )

    stored_receipt = fabric_client.wait_for_json_query(
        "ReadReceipt",
        [receipt["id"]],
        predicate=lambda stored: receipt_content_matches(stored, receipt),
        description=(
            f"receipt id={receipt['id']}"
        ),
    )

    return stored_receipt


def get_patient_timeline(
    patient_pseudo_id: str,
) -> list[dict[str, Any]]:
    try:
        output = fabric_client.query(
            "GetPatientTimeline",
            [patient_pseudo_id],
        )
    except RuntimeError as exc:
        message = str(exc).lower()

        if (
            "does not exist" in message
            or "not found" in message
        ):
            return []

        raise

    if not output:
        return []

    return json.loads(output)


def get_active_consent_policy(
    patient_pseudo_id: str,
) -> dict[str, Any] | None:
    try:
        output = fabric_client.query(
            "GetActiveConsent",
            [patient_pseudo_id],
        )
    except RuntimeError as exc:
        message = str(exc).lower()

        if (
            "does not exist" in message
            or "not found" in message
        ):
            return None

        raise

    if not output:
        return None

    return json.loads(output)


def create_consent_policy(
    policy: dict[str, Any],
) -> str:
    invoke_output = fabric_client.invoke(
        "CreateConsent",
        [
            policy["patientPseudoId"],
            json.dumps(
                policy["allowedOrgs"],
                separators=(",", ":"),
            ),
            json.dumps(
                policy["resourceTypes"],
                separators=(",", ":"),
            ),
            policy["purpose"],
            (
                "true"
                if policy.get("enabled", True)
                else "false"
            ),
            policy.get("validFrom") or "",
            policy.get("validUntil") or "",
            policy["updatedAt"],
        ],
    )

    fabric_client.wait_for_json_query(
        "GetActiveConsent",
        [policy["patientPseudoId"]],
        predicate=lambda stored: (
            _consent_policy_matches(
                stored,
                policy,
            )
        ),
        description=(
            "created consent policy for patient "
            f"{policy['patientPseudoId']}"
        ),
    )

    return invoke_output


def read_receipt(
    receipt_id: str,
) -> dict[str, Any]:
    output = fabric_client.query(
        "ReadReceipt",
        [receipt_id],
    )

    if not output:
        raise RuntimeError(
            f"Receipt {receipt_id} was not returned by Fabric"
        )

    return json.loads(output)


def evaluate_access_and_create_receipt(
    receipt_id: str,
    patient_pseudo_id: str,
    request_org: str,
    resource_type: str,
    purpose: str,
    profile_version: str,
) -> dict[str, Any]:
    fabric_client.invoke(
        "EvaluateAccessAndCreateReceipt",
        [
            receipt_id,
            patient_pseudo_id,
            request_org,
            resource_type,
            purpose,
            profile_version,
        ],
    )

    return fabric_client.wait_for_json_query(
        "ReadReceipt",
        [receipt_id],
        predicate=lambda stored: (
            isinstance(stored, dict)
            and str(stored.get("id", ""))
            == str(receipt_id)
        ),
        description=(
            f"access receipt id={receipt_id}"
        ),
    )


def update_consent_policy(
    policy: dict[str, Any],
) -> str:
    invoke_output = fabric_client.invoke(
        "UpdateConsent",
        [
            policy["patientPseudoId"],
            json.dumps(
                policy["allowedOrgs"],
                separators=(",", ":"),
            ),
            json.dumps(
                policy["resourceTypes"],
                separators=(",", ":"),
            ),
            policy["purpose"],
            (
                "true"
                if policy.get("enabled", True)
                else "false"
            ),
            policy.get("validFrom") or "",
            policy.get("validUntil") or "",
            policy["updatedAt"],
        ],
    )

    fabric_client.wait_for_json_query(
        "GetActiveConsent",
        [policy["patientPseudoId"]],
        predicate=lambda stored: (
            _consent_policy_matches(
                stored,
                policy,
            )
        ),
        description=(
            "updated consent policy for patient "
            f"{policy['patientPseudoId']}"
        ),
    )

    return invoke_output


def revoke_consent_policy(
    patient_pseudo_id: str,
    updated_at: str,
) -> str:
    invoke_output = fabric_client.invoke(
        "RevokeConsent",
        [
            patient_pseudo_id,
            updated_at,
        ],
    )

    fabric_client.wait_for_json_query(
        "GetActiveConsent",
        [patient_pseudo_id],
        predicate=lambda stored: (
            isinstance(stored, dict)
            and str(
                stored.get(
                    "patientPseudoId",
                    "",
                )
            )
            == str(patient_pseudo_id)
            and not _fabric_bool(
                stored.get("enabled")
            )
            and str(stored.get("updatedAt") or "")
            == str(updated_at)
        ),
        description=(
            "revoked consent policy for patient "
            f"{patient_pseudo_id}"
        ),
    )

    return invoke_output
