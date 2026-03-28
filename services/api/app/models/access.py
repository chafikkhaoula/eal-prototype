from pydantic import BaseModel, Field


class AccessRequest(BaseModel):
    patientPseudoId: str = Field(min_length=1)
    requestOrg: str = Field(min_length=1)
    resourceType: str = Field(min_length=1)
    purpose: str = Field(min_length=1)
