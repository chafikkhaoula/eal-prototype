from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    API_PORT: int = 8000
    HAPI_BASE_URL: str = "http://hapi-fhir:8080/fhir"
    IPFS_API_URL: str = "http://ipfs:5001"
    IPFS_GATEWAY_URL: str = "http://localhost:8081"

    PROFILE_URL: str = "https://eal.local/fhir/StructureDefinition/eal-transaction-bundle"
    PROFILE_VERSION: str = "eal-ig-lite-1.0.0"

    FABRIC_CHANNEL: str = "mychannel"
    FABRIC_CHAINCODE: str = "receipts"
    FABRIC_CFG_PATH: str = "/fabric/config"
    FABRIC_TLS_ENABLED: bool = True

    FABRIC_MSP_ID: str = "Org1MSP"
    FABRIC_PEER_ADDRESS: str = "peer0.org1.example.com:7051"
    FABRIC_PEER_TLS_ROOTCERT_FILE: str = "/fabric/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
    FABRIC_ADMIN_MSP: str = "/fabric/organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp"

    FABRIC_ENDORSING_PEERS: str = "peer0.org1.example.com:7051,peer0.org2.example.com:9051"
    FABRIC_ENDORSING_TLS_CERTS: str = "/fabric/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt,/fabric/organizations/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt"
    FABRIC_REQUIRED_ENDORSERS: int = 3

    FABRIC_ORDERER_ADDRESS: str = "orderer.example.com:7050"
    FABRIC_ORDERER_TLS_HOSTNAME: str = "orderer.example.com"
    FABRIC_ORDERER_CA: str = "/fabric/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem"
    FABRIC_CRYPTO_BASE: str = "/fabric/organizations"

    CONSENT_STORE_PATH: str = "/app/data/consent_policies.json"
    RECEIPT_QUEUE_PATH: str = "/app/data/pending_receipts.json"

    EAL_AUTH_SECRET: str = ""
    EAL_AUTH_USERS_PATH: str = "/app/data/identity/users.json"
    EAL_ACTOR_REGISTRY_PATH: str = "/app/data/identity/actors.json"

    EAL_DEMO_PATIENTS_ENABLED: bool = False
    EAL_DEMO_PATIENTS_DB: str = "/app/data/demo_patients.sqlite3"
    EAL_CONTROLLED_CONTENT_ENABLED: bool = False

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
