from pydantic import BaseModel, Field
from typing import Optional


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
