from typing import Any

ALLOWED_GENDERS = {"female", "male", "other", "unknown"}
ALLOWED_PURPOSES = {"treatment", "emergency", "care-coordination", "follow-up", "second-opinion"}
ALLOWED_ORGANIZATIONS = {"org-A", "org-B", "org-C", "org-Lab", "org-Clinic"}
ALLOWED_RESOURCE_TYPES = {"Observation", "DocumentReference", "DiagnosticReport", "Encounter"}

OBSERVATION_CATALOG: dict[str, dict[str, Any]] = {
    "59408-5": {
        "label": "Oxygen saturation",
        "system": "http://loinc.org",
        "display": "Oxygen saturation in Arterial blood by Pulse oximetry",
        "unit": "%",
        "unitCode": "%",
        "min": 0,
        "max": 100,
    },
    "9279-1": {
        "label": "Respiratory rate",
        "system": "http://loinc.org",
        "display": "Respiratory rate",
        "unit": "breaths/minute",
        "unitCode": "/min",
        "min": 0,
        "max": 80,
    },
    "8310-5": {
        "label": "Body temperature",
        "system": "http://loinc.org",
        "display": "Body temperature",
        "unit": "°C",
        "unitCode": "Cel",
        "min": 30,
        "max": 45,
    },
    "8867-4": {
        "label": "Heart rate",
        "system": "http://loinc.org",
        "display": "Heart rate",
        "unit": "beats/minute",
        "unitCode": "/min",
        "min": 0,
        "max": 250,
    },
    "29463-7": {
        "label": "Body weight",
        "system": "http://loinc.org",
        "display": "Body weight",
        "unit": "kg",
        "unitCode": "kg",
        "min": 0,
        "max": 500,
    },
    "2339-0": {
        "label": "Blood glucose",
        "system": "http://loinc.org",
        "display": "Glucose [Mass/volume] in Blood",
        "unit": "mg/dL",
        "unitCode": "mg/dL",
        "min": 0,
        "max": 1000,
    },
}

DOCUMENT_TYPE_CATALOG: dict[str, dict[str, str]] = {
    "34108-1": {
        "label": "Outpatient Note",
        "system": "http://loinc.org",
        "display": "Outpatient Note",
    },
    "18842-5": {
        "label": "Discharge summary",
        "system": "http://loinc.org",
        "display": "Discharge summary",
    },
    "11502-2": {
        "label": "Laboratory report",
        "system": "http://loinc.org",
        "display": "Laboratory report",
    },
    "18748-4": {
        "label": "Diagnostic imaging report",
        "system": "http://loinc.org",
        "display": "Diagnostic imaging report",
    },
}


def validate_gender(value: str | None) -> None:
    if value is None or value == "":
        return
    if value not in ALLOWED_GENDERS:
        raise ValueError(f"Unsupported gender: {value}")


def validate_observation_fields(*, code: str, system: str, display: str, numeric_value: float) -> None:
    spec = OBSERVATION_CATALOG.get(code)
    if not spec:
        raise ValueError(f"Unsupported observation code: {code}")

    if system != spec["system"]:
        raise ValueError(f"Invalid coding system for code {code}")

    if display != spec["display"]:
        raise ValueError(f"Invalid clinical display for code {code}")

    if numeric_value < spec["min"] or numeric_value > spec["max"]:
        raise ValueError(
            f"Value {numeric_value} out of range for {code}. "
            f"Expected between {spec['min']} and {spec['max']}"
        )


def validate_document_fields(*, code: str, system: str, display: str) -> None:
    spec = DOCUMENT_TYPE_CATALOG.get(code)
    if not spec:
        raise ValueError(f"Unsupported document type code: {code}")

    if system != spec["system"]:
        raise ValueError(f"Invalid document type system for code {code}")

    if display != spec["display"]:
        raise ValueError(f"Invalid document type display for code {code}")


def validate_purpose(value: str | None) -> None:
    if value is None or value == "":
        return
    if value not in ALLOWED_PURPOSES:
        raise ValueError(f"Unsupported purpose: {value}")


def validate_organization(value: str | None) -> None:
    if value is None or value == "":
        return
    if value not in ALLOWED_ORGANIZATIONS:
        raise ValueError(f"Unsupported organization: {value}")


def validate_resource_type(value: str | None) -> None:
    if value is None or value == "":
        return
    if value not in ALLOWED_RESOURCE_TYPES:
        raise ValueError(f"Unsupported resource type: {value}")
