from typing import Optional

from pydantic import BaseModel, Field, field_validator, model_validator

from app.services.clinical_catalog import (
    ALLOWED_GENDERS,
    OBSERVATION_CATALOG,
    validate_observation_fields,
    validate_purpose,
)


class ObservationValueQuantity(BaseModel):
    value: float
    unit: str
    system: str = "http://unitsofmeasure.org"
    code: str


class PublishObservationRequest(BaseModel):
    patientPseudoId: str = Field(min_length=1)
    patientGender: Optional[str] = None
    patientBirthDate: Optional[str] = None

    organizationId: str = Field(min_length=1)
    purpose: str = Field(min_length=1)

    observationCode: str = Field(min_length=1)
    observationSystem: str = Field(min_length=1)
    observationDisplay: str = Field(min_length=1)

    effectiveDateTime: str = Field(min_length=1)
    valueQuantity: ObservationValueQuantity

    submitToFhir: bool = True

    @field_validator("patientGender")
    @classmethod
    def validate_patient_gender(cls, value: Optional[str]) -> Optional[str]:
        if value is None or value == "":
            return value
        if value not in ALLOWED_GENDERS:
            raise ValueError(f"patientGender must be one of: {', '.join(sorted(ALLOWED_GENDERS))}")
        return value

    @field_validator("purpose")
    @classmethod
    def validate_purpose_field(cls, value: str) -> str:
        validate_purpose(value)
        return value

    @model_validator(mode="after")
    def validate_catalog_and_value(self):
        validate_observation_fields(
            code=self.observationCode,
            system=self.observationSystem,
            display=self.observationDisplay,
            numeric_value=self.valueQuantity.value,
        )

        spec = OBSERVATION_CATALOG[self.observationCode]

        if self.valueQuantity.unit != spec["unit"]:
            raise ValueError(f"Invalid unit for code {self.observationCode}")

        if self.valueQuantity.code != spec["unitCode"]:
            raise ValueError(f"Invalid unit code for code {self.observationCode}")

        return self
