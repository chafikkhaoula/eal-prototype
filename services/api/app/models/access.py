from app.services.clinical_catalog import validate_organization, validate_purpose, validate_resource_type
from pydantic import BaseModel, Field, field_validator


class AccessRequest(BaseModel):
    patientPseudoId: str = Field(min_length=1)
    requestOrg: str = Field(min_length=1)
    resourceType: str = Field(min_length=1)
    purpose: str = Field(min_length=1)

    @field_validator("requestOrg")
    @classmethod
    def validate_request_org(cls, value: str) -> str:
        validate_organization(value)
        return value

    @field_validator("resourceType")
    @classmethod
    def validate_access_resource_type(cls, value: str) -> str:
        validate_resource_type(value)
        return value

    @field_validator("purpose")
    @classmethod
    def validate_access_purpose(cls, value: str) -> str:
        validate_purpose(value)
        return value
