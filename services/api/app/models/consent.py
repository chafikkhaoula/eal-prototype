from pydantic import BaseModel, Field


class ConsentRequest(BaseModel):
    patientPseudoId: str = Field(min_length=1)
    allowedOrgs: list[str]
    resourceTypes: list[str]
    purpose: str = Field(min_length=1)
    enabled: bool = True
