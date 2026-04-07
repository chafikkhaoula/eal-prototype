from app.services.clinical_catalog import validate_purpose
from pydantic import BaseModel, Field, field_validator


class ConsentRequest(BaseModel):
    patientPseudoId: str = Field(min_length=1)
    allowedOrgs: list[str]
    resourceTypes: list[str]
    purpose: str = Field(min_length=1)
    enabled: bool = True
    validFrom: str | None = None
    validUntil: str | None = None

    @field_validator("purpose")
    @classmethod
    def validate_consent_purpose(cls, value: str) -> str:
        validate_purpose(value)
        return value
