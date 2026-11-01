# EAL — origine contrôlée des reçus d’accès

## Propriété et périmètre

Tout nouveau reçu `ACCESS_GRANTED` ou `ACCESS_DENIED` doit être calculé par `EvaluateAccessAndCreateReceipt` à partir de la politique du ledger. L’identité qui propose les écritures EAL doit être le signataire gateway explicitement autorisé par le package de chaincode.

Le backend actuel signe toutes les propositions avec une identité Fabric de service unique, configurée par `FABRIC_MSP_ID` et `FABRIC_ADMIN_MSP`. `requestOrg` reste une organisation demandée dans l’évaluation de politique : elle ne représente pas automatiquement le MSP du signataire. Le correctif conserve ce modèle de gateway de confiance. Il ne réalise pas l’authentification cryptographique de l’organisation de l’utilisateur final.

## Modifications

- `CreateReceipt` refuse les deux événements d’accès, y compris pour le gateway autorisé. Les décisions génériques `GRANTED` et `DENIED` sont également réservées au chemin d’évaluation, afin de ne pas les présenter dans un autre type de reçu.
- Les cinq méthodes d’écriture vérifient le MSP et le SHA-256 DER du certificat X.509 du signataire : création, modification et révocation de consentement, création générique de reçu et évaluation d’accès. Cela protège également l’état du consentement contre une modification directe par un autre signataire membre du canal.
- Les nouveaux reçus enregistrent `txId`, `issuerMSPID`, `issuerId` et `issuerCertificateSHA256`, dérivés du contexte Fabric. Les reçus d’accès portent aussi `evaluationMethod=EvaluateAccessAndCreateReceipt`.
- La version de politique, ses bornes de validité, le motif et la décision continuent de provenir de la lecture et de l’évaluation existantes dans la transaction. Le timestamp reste celui de la proposition Fabric ; ce n’est pas une horloge de commit.
- Les champs ajoutés sont facultatifs dans le JSON **et dans les métadonnées du Contract API**. Les anciens reçus restent lisibles via le dispatcher Fabric, sans leur attribuer rétrospectivement un émetteur ou une preuve d’évaluation.

## Configuration déterministe

`gateway_identity_policy.go` contient le MSP, l’empreinte et le certificat public du gateway. L’installateur les extrait du répertoire `signcerts` utilisé par le backend courant et vérifie leur cohérence. Aucune clé privée n’est exportée. La requête de lecture de définition utilise le peer CLI et ses identifiants MSP résidents habituels. Le fichier généré est commité avec le correctif et doit être identique dans le package installé sur tous les endorsers.

La politique d’autorisation du chaincode ne dépend d’aucune variable d’environnement propre à un peer. Le template sans identité configurée refuse toutes les écritures. Un changement ou renouvellement du certificat gateway demande une mise à jour explicite de cette liaison et du package approuvé. Cette première version autorise un seul certificat ; la rotation et la gouvernance multi-identités nécessitent un protocole dédié.

Les validations de signature, d’appartenance au MSP et de révocation du certificat restent des responsabilités de Fabric. Le contrôle applicatif supplémentaire limite ensuite le signataire accepté pour les écritures EAL. Le certificat public embarqué ne confère aucun pouvoir de signature.

## Vérification

Après configuration de la liaison publique :

```bash
cd services/fabric/chaincode/receipts-go
GOTOOLCHAIN=local GOMAXPROCS=2 go test -mod=vendor -p 1 -count=1 ./...
GOTOOLCHAIN=local GOMAXPROCS=2 go build -mod=vendor -p 1 -o /tmp/eal-receiptscc .
```

Les tests couvrent les créations manuelles de décisions, les identités manquantes ou différentes, les cinq points d’entrée d’écriture, les décisions autorisées/refusées, une politique révoquée, les erreurs sans écriture, les opérations légitimes et la lecture des anciens reçus. Des tests passent par le véritable dispatcher `contractapi.Invoke` et le décodage `SerializedIdentity` du CID, avec un certificat public de test.

La frontière ledger des tests est simulée. Ces tests ne prouvent pas l’endossement réseau, la validation de signature par les peers, l’ordre de commit ou les conflits MVCC. Les expériences de révocation concurrente devront traiter ces propriétés séparément.

## Déploiement

L’application locale du patch et sa compilation ne changent pas le chaincode actif sur le réseau. L’installateur conserve une lecture de la définition actuellement commitée, lorsqu’elle est accessible. Le déploiement nécessite ensuite le cycle Fabric de packaging, installation, approbations et commit d’une nouvelle définition. Un redémarrage de l’UI ou de l’API n’active pas ce contrôle.

Les anciens reçus et les campagnes au commit `58cb303`, puis au commit `c8ab0b8`, conservent leur contexte d’origine. Le champ `evaluationMethod` ajouté ne doit pas être utilisé pour requalifier les anciens événements.

Cette protection du chemin d’écriture est un durcissement mesurable du prototype. Elle ne constitue pas, à elle seule, une preuve d’originalité scientifique, de consentement utilisateur authentique, de libération effective d’un document, ou de complétude indépendante d’un export d’audit. La confiance dans le gateway et ses contrôles de rôle applicatifs reste explicite.

## Sources primaires

- [Fabric : contrôle d’accès dans le chaincode](https://hyperledger-fabric.readthedocs.io/en/release-2.5/chaincode4ade.html#chaincode-access-control).
- [Fabric : ACL du canal et distinction avec le contrôle applicatif](https://hyperledger-fabric.readthedocs.io/en/release-2.5/access_control.html).
- [Fabric : cycle de vie du chaincode](https://hyperledger-fabric.readthedocs.io/en/release-2.5/chaincode_lifecycle.html).
- Interfaces CID et règles `metadata:",optional"` : versions vendored du projet, respectivement `fabric-chaincode-go/v2` v2.0.0 et `fabric-contract-api-go/v2` v2.2.0.
