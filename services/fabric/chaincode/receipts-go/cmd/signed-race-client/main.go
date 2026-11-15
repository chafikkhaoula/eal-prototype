// signed-race-client separates endorsement from broadcast. It never retries a
// broadcast and never receives an enrolled actor's private signing key.
package main

import (
    "bytes"
    "context"
    "crypto/ecdsa"
    "crypto/rand"
    "crypto/sha256"
    "crypto/tls"
    "crypto/x509"
    "encoding/asn1"
    "encoding/hex"
    "encoding/json"
    "encoding/pem"
    "fmt"
    "io"
    "math/big"
    "net"
    "os"
    "reflect"
    "sync"
    "time"

    cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
    rw "github.com/hyperledger/fabric-protos-go-apiv2/ledger/rwset"
    kv "github.com/hyperledger/fabric-protos-go-apiv2/ledger/rwset/kvrwset"
    mb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
    ob "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
    pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials"
    "google.golang.org/protobuf/proto"
    "google.golang.org/protobuf/types/known/timestamppb"
)

const schema = "EAL_SIGNED_RACE_CANDIDATE_V1"

type Endpoint struct { Address string `json:"address"`; CA string `json:"ca"`; MSP string `json:"msp"`; ServerName string `json:"serverName"` }
type Config struct {
    Channel string `json:"channel"`; Chaincode string `json:"chaincode"`
    MSP string `json:"msp"`; Certificate string `json:"certificate"`; Key string `json:"key"`
    GatewayPin string `json:"gatewayPin"`; Peers []Endpoint `json:"peers"`; Orderer Endpoint `json:"orderer"`
}
type ActorEnvelope struct { Body string `json:"body"`; Signature string `json:"signature"` }
type Candidate struct {
    Schema string `json:"schema"`; TxID string `json:"txId"`
    Proposal []byte `json:"proposalBase64"`; SignedProposal []byte `json:"signedProposalBase64"`
    Envelope []byte `json:"envelopeBase64"`; Receipt json.RawMessage `json:"simulatedReceipt"`
    ReceiptPayload []byte `json:"simulatedReceiptPayloadBase64,omitempty"`
    Endorsers []string `json:"endorsers"`; PreparedAt string `json:"preparedAt"`
    PolicyRead PolicyRead `json:"policyRead"`
}
type PolicyRead struct { Key string `json:"key"`; Block uint64 `json:"block"`; TransactionIndex uint64 `json:"transactionIndex"` }
type Input struct {
    Action string `json:"action"`; Config Config `json:"config"`
    Actor *ActorEnvelope `json:"actorEnvelope,omitempty"`; Candidates []Candidate `json:"candidates,omitempty"`
}
type Identity struct { creator []byte; certificate *x509.Certificate; key *ecdsa.PrivateKey }

func marshal(v proto.Message) ([]byte,error) { return proto.MarshalOptions{Deterministic:true}.Marshal(v) }
func hash(v []byte) []byte { d:=sha256.Sum256(v); return d[:] }
func digest(v []byte) string { return hex.EncodeToString(hash(v)) }
func join(a,b []byte) []byte { return append(append([]byte{},a...),b...) }
func readJSON(raw []byte,v any) error {
    d:=json.NewDecoder(bytes.NewReader(raw)); d.DisallowUnknownFields()
    if e:=d.Decode(v);e!=nil{return e};if e:=d.Decode(new(any));e!=io.EOF{return fmt.Errorf("one JSON object required")};return nil
}
// The receipt projection is ordinary JSON passed through the Python client.
// Its whitespace and property order are not signed. Authoritative receipt
// bytes remain inside the endorsed ChaincodeAction and signed envelope.
// Keep their base64 copy byte-exact, and compare the projection structurally.
func receiptValue(raw []byte) (any,error) {
    d:=json.NewDecoder(bytes.NewReader(raw));d.UseNumber()
    var value func(int) (any,error)
    value=func(depth int) (any,error) {
        if depth>64{return nil,fmt.Errorf("receipt JSON nesting limit")}
        token,e:=d.Token();if e!=nil{return nil,e}
        delim,ok:=token.(json.Delim);if !ok{return token,nil}
        switch delim {
        case '{':
            object:=map[string]any{}
            for d.More(){key,e:=d.Token();if e!=nil{return nil,e};name,ok:=key.(string);if !ok{return nil,fmt.Errorf("JSON property required")};if _,exists:=object[name];exists{return nil,fmt.Errorf("duplicate receipt JSON property")};v,e:=value(depth+1);if e!=nil{return nil,e};object[name]=v}
            end,e:=d.Token();if e!=nil || end!=json.Delim('}'){return nil,fmt.Errorf("receipt JSON object incomplete")};return object,nil
        case '[':
            array:=[]any{};for d.More(){v,e:=value(depth+1);if e!=nil{return nil,e};array=append(array,v)}
            end,e:=d.Token();if e!=nil || end!=json.Delim(']'){return nil,fmt.Errorf("receipt JSON array incomplete")};return array,nil
        default:return nil,fmt.Errorf("unexpected receipt JSON delimiter")
        }
    }
    result,e:=value(0);if e!=nil{return nil,e};if _,e=d.Token();e!=io.EOF{return nil,fmt.Errorf("one receipt JSON value required")}
    if _,ok:=result.(map[string]any);!ok{return nil,fmt.Errorf("receipt JSON object required")};return result,nil
}
func sameReceiptJSON(wire,projection []byte) bool {
    a,e:=receiptValue(wire);if e!=nil{return false};b,e:=receiptValue(projection);return e==nil && reflect.DeepEqual(a,b)
}
func loadIdentity(c Config) (*Identity,error) {
    if c.Channel!="mychannel" || c.Chaincode!="receipts" || c.MSP!="Org1MSP" || len(c.GatewayPin)!=64 || len(c.Peers)!=3 { return nil,fmt.Errorf("reviewed three-endorser configuration required") }
    certPEM,e:=os.ReadFile(c.Certificate);if e!=nil{return nil,e}; p,rest:=pem.Decode(certPEM)
    if p==nil || p.Type!="CERTIFICATE" || len(bytes.TrimSpace(rest))!=0{return nil,fmt.Errorf("one gateway certificate required")}
    cert,e:=x509.ParseCertificate(p.Bytes);if e!=nil{return nil,e};if digest(cert.Raw)!=c.GatewayPin{return nil,fmt.Errorf("gateway certificate pin differs")}
    raw,e:=os.ReadFile(c.Key);if e!=nil{return nil,e}; k,_:=pem.Decode(raw);if k==nil{return nil,fmt.Errorf("gateway key PEM required")}
    var key *ecdsa.PrivateKey
    if parsed,e:=x509.ParsePKCS8PrivateKey(k.Bytes);e==nil { key,_=parsed.(*ecdsa.PrivateKey) } else { key,_=x509.ParseECPrivateKey(k.Bytes) }
    if key==nil || !key.PublicKey.Equal(cert.PublicKey){return nil,fmt.Errorf("gateway signing identity differs")}
    creator,e:=marshal(&mb.SerializedIdentity{Mspid:c.MSP,IdBytes:certPEM});if e!=nil{return nil,e}
    seen:=map[string]bool{}
    for _,p:=range c.Peers { if seen[p.MSP] || (p.MSP!="Org1MSP" && p.MSP!="Org2MSP" && p.MSP!="Org3MSP") {return nil,fmt.Errorf("reviewed Org1/2/3 endorsers required")};seen[p.MSP]=true }
    return &Identity{creator:creator,certificate:cert,key:key},nil
}
func (id *Identity) sign(raw []byte) ([]byte,error) {
    r,s,e:=ecdsa.Sign(rand.Reader,id.key,hash(raw));if e!=nil{return nil,e}
    half:=new(big.Int).Rsh(new(big.Int).Set(id.key.Params().N),1)
    if s.Cmp(half)>0{s.Sub(id.key.Params().N,s)}
    return asn1.Marshal(struct{R,S *big.Int}{r,s})
}
func verify(cert *x509.Certificate,raw,sig []byte) bool { k,ok:=cert.PublicKey.(*ecdsa.PublicKey);return ok && ecdsa.VerifyASN1(k,hash(raw),sig) }
func dial(ctx context.Context,p Endpoint) (*grpc.ClientConn,error) {
    roots:=x509.NewCertPool();raw,e:=os.ReadFile(p.CA);if e!=nil{return nil,e};if !roots.AppendCertsFromPEM(raw){return nil,fmt.Errorf("TLS CA required")}
    server:=p.ServerName;if server=="" {server,_,e=net.SplitHostPort(p.Address);if e!=nil{return nil,e}}
    return grpc.DialContext(ctx,p.Address,grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs:roots,ServerName:server,MinVersion:tls.VersionTLS12})),grpc.WithBlock(),grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16<<20)))
}
func proposal(id *Identity,c Config,chaincode string,args []string) (*pb.Proposal,*pb.SignedProposal,string,error) {
    nonce:=make([]byte,24);if _,e:=rand.Read(nonce);e!=nil{return nil,nil,"",e};txID:=digest(join(nonce,id.creator))
    ext,e:=marshal(&pb.ChaincodeHeaderExtension{ChaincodeId:&pb.ChaincodeID{Name:chaincode}});if e!=nil{return nil,nil,"",e}
    ch,e:=marshal(&cb.ChannelHeader{Type:int32(cb.HeaderType_ENDORSER_TRANSACTION),Timestamp:timestamppb.Now(),ChannelId:c.Channel,TxId:txID,Epoch:0,Extension:ext});if e!=nil{return nil,nil,"",e}
    sh,e:=marshal(&cb.SignatureHeader{Creator:id.creator,Nonce:nonce});if e!=nil{return nil,nil,"",e}
    header,e:=marshal(&cb.Header{ChannelHeader:ch,SignatureHeader:sh});if e!=nil{return nil,nil,"",e}
    argv:=make([][]byte,len(args));for i,arg:=range args{argv[i]=[]byte(arg)}
    invocation,e:=marshal(&pb.ChaincodeInvocationSpec{ChaincodeSpec:&pb.ChaincodeSpec{Type:pb.ChaincodeSpec_GOLANG,ChaincodeId:&pb.ChaincodeID{Name:chaincode},Input:&pb.ChaincodeInput{Args:argv}}});if e!=nil{return nil,nil,"",e}
    cpp,e:=marshal(&pb.ChaincodeProposalPayload{Input:invocation});if e!=nil{return nil,nil,"",e}
    p:=&pb.Proposal{Header:header,Payload:cpp};raw,e:=marshal(p);if e!=nil{return nil,nil,"",e};sig,e:=id.sign(raw)
    return p,&pb.SignedProposal{ProposalBytes:raw,Signature:sig},txID,e
}
func validateResponse(p *pb.Proposal,r *pb.ProposalResponse,expectedMSP string) error {
    if r==nil || r.Response==nil || r.Response.Status!=200 || r.Endorsement==nil{return fmt.Errorf("endorsement rejected: %v",r.GetResponse())}
    prp:=new(pb.ProposalResponsePayload);if e:=proto.Unmarshal(r.Payload,prp);e!=nil{return e}
    // Fabric protoutil.GetProposalHash1 (v2.5.4): the TWO header fields are
    // concatenated directly. Neither the Header protobuf wrapper nor the
    // serialized Proposal is part of the preimage. Transient data is excluded.
    cpp:=new(pb.ChaincodeProposalPayload);if e:=proto.Unmarshal(p.Payload,cpp);e!=nil{return e};cpp.TransientMap=nil
    header:=new(cb.Header);if e:=proto.Unmarshal(p.Header,header);e!=nil{return e}
    clean,e:=marshal(&pb.ChaincodeProposalPayload{Input:cpp.Input});if e!=nil{return e}
    if !bytes.Equal(prp.ProposalHash,hash(join(join(header.ChannelHeader,header.SignatureHeader),clean))){return fmt.Errorf("endorsed proposal hash differs")}
    action:=new(pb.ChaincodeAction);if e:=proto.Unmarshal(prp.Extension,action);e!=nil{return e}
    if action.Response==nil || action.Response.Status!=200 || !proto.Equal(action.Response,r.Response){return fmt.Errorf("endorsed response differs")}
    identity:=new(mb.SerializedIdentity);if e:=proto.Unmarshal(r.Endorsement.Endorser,identity);e!=nil{return e}
    block,_:=pem.Decode(identity.IdBytes);if block==nil{return fmt.Errorf("endorser certificate required")};cert,e:=x509.ParseCertificate(block.Bytes);if e!=nil{return e}
    if identity.Mspid!=expectedMSP || !verify(cert,join(r.Payload,r.Endorsement.Endorser),r.Endorsement.Signature){return fmt.Errorf("endorser identity/signature differs")}
    return nil
}
func policyRead(p *pb.Proposal,action *pb.ChaincodeAction) (PolicyRead,error) {
    cpp:=new(pb.ChaincodeProposalPayload);if e:=proto.Unmarshal(p.Payload,cpp);e!=nil{return PolicyRead{},e}
    invocation:=new(pb.ChaincodeInvocationSpec);if e:=proto.Unmarshal(cpp.Input,invocation);e!=nil{return PolicyRead{},e}
    spec:=invocation.ChaincodeSpec
    if spec==nil || spec.ChaincodeId==nil || spec.ChaincodeId.Name!="receipts" || spec.Input==nil || len(spec.Input.Args)!=3 || string(spec.Input.Args[0])!="SubmitSignedRequest"{return PolicyRead{},fmt.Errorf("signed receipts invocation required")}
    var body struct { Schema string `json:"schema"`; Operation string `json:"operation"`; Patient string `json:"patientPseudoId"` }
    if e:=json.Unmarshal(spec.Input.Args[1],&body);e!=nil{return PolicyRead{},e}
    if body.Schema!="EAL_SIGNED_REQUEST_V1" || body.Patient=="" || (body.Operation!="ACCESS_EVALUATE" && body.Operation!="CONSENT_REVOKE"){return PolicyRead{},fmt.Errorf("signed access/revoke intent required")}
    key:="consent:"+body.Patient;sets:=new(rw.TxReadWriteSet);if e:=proto.Unmarshal(action.Results,sets);e!=nil{return PolicyRead{},e}
    reads:=[]PolicyRead{}
    for _,ns:=range sets.NsRwset {if ns.Namespace!="receipts"{continue};set:=new(kv.KVRWSet);if e:=proto.Unmarshal(ns.Rwset,set);e!=nil{return PolicyRead{},e};for _,r:=range set.Reads{if r.Key==key && r.Version!=nil{reads=append(reads,PolicyRead{Key:key,Block:r.Version.BlockNum,TransactionIndex:r.Version.TxNum})}}}
    if len(reads)!=1{return PolicyRead{},fmt.Errorf("one existing consent-policy read version required")};return reads[0],nil
}
func prepare(ctx context.Context,c Config,id *Identity,actor ActorEnvelope) (*Candidate,error) {
    var body struct { Schema string `json:"schema"`; Operation string `json:"operation"` }
    if e:=json.Unmarshal([]byte(actor.Body),&body);e!=nil{return nil,e}
    if body.Schema!="EAL_SIGNED_REQUEST_V1" || (body.Operation!="ACCESS_EVALUATE" && body.Operation!="CONSENT_REVOKE"){return nil,fmt.Errorf("only signed access/revoke candidates allowed")}
    p,sp,tx,e:=proposal(id,c,c.Chaincode,[]string{"SubmitSignedRequest",actor.Body,actor.Signature});if e!=nil{return nil,e}
    responses:=[]*pb.ProposalResponse{};endorsers:=[]string{}
    for _,endpoint:=range c.Peers {
        conn,e:=dial(ctx,endpoint);if e!=nil{return nil,e}
        response,e:=pb.NewEndorserClient(conn).ProcessProposal(ctx,sp);conn.Close();if e!=nil{return nil,e}
        if e=validateResponse(p,response,endpoint.MSP);e!=nil{return nil,e}
        if len(responses)>0 && !bytes.Equal(responses[0].Payload,response.Payload){return nil,fmt.Errorf("endorsers simulated different state")}
        responses=append(responses,response);endorsers=append(endorsers,endpoint.Address)
    }
    header:=new(cb.Header);if e=proto.Unmarshal(p.Header,header);e!=nil{return nil,e}
    endorsements:=[]*pb.Endorsement{};for _,r:=range responses{endorsements=append(endorsements,r.Endorsement)}
    capBytes,e:=marshal(&pb.ChaincodeActionPayload{ChaincodeProposalPayload:p.Payload,Action:&pb.ChaincodeEndorsedAction{ProposalResponsePayload:responses[0].Payload,Endorsements:endorsements}});if e!=nil{return nil,e}
    txBytes,e:=marshal(&pb.Transaction{Actions:[]*pb.TransactionAction{{Header:header.SignatureHeader,Payload:capBytes}}});if e!=nil{return nil,e}
    payload,e:=marshal(&cb.Payload{Header:header,Data:txBytes});if e!=nil{return nil,e};signature,e:=id.sign(payload);if e!=nil{return nil,e}
    envelope,e:=marshal(&cb.Envelope{Payload:payload,Signature:signature});if e!=nil{return nil,e}
    proposalBytes,_:=marshal(p);signedBytes,_:=marshal(sp)
    prp:=new(pb.ProposalResponsePayload);if e=proto.Unmarshal(responses[0].Payload,prp);e!=nil{return nil,e};action:=new(pb.ChaincodeAction);if e=proto.Unmarshal(prp.Extension,action);e!=nil{return nil,e}
    read,e:=policyRead(p,action);if e!=nil{return nil,e}
    candidate:=&Candidate{Schema:schema,TxID:tx,Proposal:proposalBytes,SignedProposal:signedBytes,Envelope:envelope,Receipt:responses[0].Response.Payload,ReceiptPayload:responses[0].Response.Payload,Endorsers:endorsers,PreparedAt:time.Now().UTC().Format(time.RFC3339Nano),PolicyRead:read}
    if e=validateCandidate(c,id,*candidate);e!=nil{return nil,e};return candidate,nil
}
func validateCandidate(c Config,id *Identity,candidate Candidate) error {
    if candidate.Schema!=schema || len(candidate.TxID)!=64 || len(candidate.Endorsers)!=len(c.Peers){return fmt.Errorf("candidate schema differs")}
    p:=new(pb.Proposal);if e:=proto.Unmarshal(candidate.Proposal,p);e!=nil{return e}
    sp:=new(pb.SignedProposal);if e:=proto.Unmarshal(candidate.SignedProposal,sp);e!=nil{return e}
    if !bytes.Equal(sp.ProposalBytes,candidate.Proposal) || !verify(id.certificate,sp.ProposalBytes,sp.Signature){return fmt.Errorf("proposal signature differs")}
    env:=new(cb.Envelope);if e:=proto.Unmarshal(candidate.Envelope,env);e!=nil{return e}
    if !verify(id.certificate,env.Payload,env.Signature){return fmt.Errorf("envelope signature differs")}
    payload:=new(cb.Payload);if e:=proto.Unmarshal(env.Payload,payload);e!=nil{return e}
    header:=new(cb.Header);if e:=proto.Unmarshal(p.Header,header);e!=nil{return e};if !proto.Equal(header,payload.Header){return fmt.Errorf("proposal/envelope header differs")}
    ch:=new(cb.ChannelHeader);if e:=proto.Unmarshal(header.ChannelHeader,ch);e!=nil{return e}
    sh:=new(cb.SignatureHeader);if e:=proto.Unmarshal(header.SignatureHeader,sh);e!=nil{return e}
    if ch.ChannelId!=c.Channel || ch.Type!=int32(cb.HeaderType_ENDORSER_TRANSACTION) || ch.TxId!=candidate.TxID || digest(join(sh.Nonce,sh.Creator))!=candidate.TxID || !bytes.Equal(sh.Creator,id.creator){return fmt.Errorf("candidate transaction/creator differs")}
    tx:=new(pb.Transaction);if e:=proto.Unmarshal(payload.Data,tx);e!=nil{return e}
    if len(tx.Actions)!=1 || !bytes.Equal(tx.Actions[0].Header,header.SignatureHeader){return fmt.Errorf("one matching transaction action required")}
    cap:=new(pb.ChaincodeActionPayload);if e:=proto.Unmarshal(tx.Actions[0].Payload,cap);e!=nil{return e}
    if !bytes.Equal(cap.ChaincodeProposalPayload,p.Payload) || cap.Action==nil || len(cap.Action.Endorsements)!=len(c.Peers){return fmt.Errorf("proposal/action payload differs")}
    prp:=new(pb.ProposalResponsePayload);if e:=proto.Unmarshal(cap.Action.ProposalResponsePayload,prp);e!=nil{return e}
    action:=new(pb.ChaincodeAction);if e:=proto.Unmarshal(prp.Extension,action);e!=nil{return e}
    if action.ChaincodeId==nil || action.ChaincodeId.Name!=c.Chaincode || !sameReceiptJSON(action.GetResponse().GetPayload(),candidate.Receipt){return fmt.Errorf("simulated receipt differs")}
    if len(candidate.ReceiptPayload)>0 && !bytes.Equal(action.GetResponse().GetPayload(),candidate.ReceiptPayload){return fmt.Errorf("simulated receipt wire bytes differ")}
    read,e:=policyRead(p,action);if e!=nil{return e};if read!=candidate.PolicyRead{return fmt.Errorf("candidate consent-policy read differs")}
    for i,end:=range cap.Action.Endorsements {
        if candidate.Endorsers[i]!=c.Peers[i].Address{return fmt.Errorf("candidate endorsing endpoint differs")}
        response:=&pb.ProposalResponse{Response:action.Response,Payload:cap.Action.ProposalResponsePayload,Endorsement:end}
        if e:=validateResponse(p,response,c.Peers[i].MSP);e!=nil{return e}
    }
    return nil
}
type BroadcastResult struct { TxID string `json:"txId"`; Status string `json:"broadcastStatus"`; Error string `json:"error,omitempty"`; StartedAt string `json:"startedAt"`; FinishedAt string `json:"finishedAt"` }
func broadcast(ctx context.Context,c Config,candidate Candidate) BroadcastResult {
    result:=BroadcastResult{TxID:candidate.TxID,Status:"UNKNOWN",StartedAt:time.Now().UTC().Format(time.RFC3339Nano)}
    conn,e:=dial(ctx,c.Orderer)
    if e==nil {
        defer conn.Close();var stream ob.AtomicBroadcast_BroadcastClient
        stream,e=ob.NewAtomicBroadcastClient(conn).Broadcast(ctx)
        if e==nil {
            env:=new(cb.Envelope);e=proto.Unmarshal(candidate.Envelope,env)
            if e==nil{e=stream.Send(env)}
            if e==nil {var response *ob.BroadcastResponse;response,e=stream.Recv();if e==nil{result.Status=response.Status.String();if response.Status!=cb.Status_SUCCESS{result.Error=response.Info}}}
            _=stream.CloseSend()
        }
    }
    if e!=nil{result.Error=e.Error()};result.FinishedAt=time.Now().UTC().Format(time.RFC3339Nano);return result
}
func submit(ctx context.Context,c Config,id *Identity,candidates []Candidate,parallel bool) ([]BroadcastResult,error) {
    if (!parallel && len(candidates)!=1) || (parallel && len(candidates)!=2){return nil,fmt.Errorf("one candidate or one concurrent pair required")}
    for _,candidate:=range candidates{if e:=validateCandidate(c,id,candidate);e!=nil{return nil,e}}
    if parallel && candidates[0].TxID==candidates[1].TxID{return nil,fmt.Errorf("distinct candidate transaction IDs required")}
    results:=make([]BroadcastResult,len(candidates));gate:=make(chan struct{});var wg sync.WaitGroup
    for i,candidate:=range candidates {wg.Add(1);go func(i int,candidate Candidate){defer wg.Done();<-gate;results[i]=broadcast(ctx,c,candidate)}(i,candidate)}
    close(gate);wg.Wait();return results,nil
}
func status(ctx context.Context,c Config,id *Identity,candidate Candidate) (map[string]any,error) {
    if e:=validateCandidate(c,id,candidate);e!=nil{return nil,e}
    _,sp,_,e:=proposal(id,c,"qscc",[]string{"GetBlockByTxID",c.Channel,candidate.TxID});if e!=nil{return nil,e}
    conn,e:=dial(ctx,c.Peers[0]);if e!=nil{return nil,e};defer conn.Close()
    response,e:=pb.NewEndorserClient(conn).ProcessProposal(ctx,sp);if e!=nil{return nil,e}
    if response.Response==nil{return nil,fmt.Errorf("QSCC response missing")}
    if response.Response.Status!=200{return map[string]any{"txId":candidate.TxID,"observed":false,"queryStatus":response.Response.Status,"queryMessage":response.Response.Message},nil}
    block:=new(cb.Block);if e:=proto.Unmarshal(response.Response.Payload,block);e!=nil{return nil,e}
    if block.Header==nil || block.Data==nil || block.Metadata==nil || len(block.Metadata.Metadata)<=int(cb.BlockMetadataIndex_TRANSACTIONS_FILTER){return nil,fmt.Errorf("QSCC block components missing")}
    flags:=block.Metadata.Metadata[cb.BlockMetadataIndex_TRANSACTIONS_FILTER];if len(flags)!=len(block.Data.Data){return nil,fmt.Errorf("validation flags differ")}
    expected:=new(cb.Envelope);if e:=proto.Unmarshal(candidate.Envelope,expected);e!=nil{return nil,e}
    for index,raw:=range block.Data.Data {
        env:=new(cb.Envelope);if e:=proto.Unmarshal(raw,env);e!=nil{return nil,e};payload:=new(cb.Payload);if e:=proto.Unmarshal(env.Payload,payload);e!=nil{return nil,e}
        if payload.Header==nil{continue};ch:=new(cb.ChannelHeader);if e:=proto.Unmarshal(payload.Header.ChannelHeader,ch);e!=nil{return nil,e}
        if ch.TxId==candidate.TxID {
            if !proto.Equal(env,expected){return nil,fmt.Errorf("committed candidate envelope differs")}
            code:=pb.TxValidationCode(flags[index]);return map[string]any{"txId":candidate.TxID,"observed":true,"block":block.Header.Number,"transactionIndex":index,"validationCode":int32(code),"validationName":code.String(),"blockSHA256":digest(response.Response.Payload),"envelopeSHA256":digest(raw)},nil
        }
    }
    return nil,fmt.Errorf("requested transaction missing from QSCC block")
}
func run(raw []byte) (any,error) {
    var input Input;if e:=readJSON(raw,&input);e!=nil{return nil,e}
    id,e:=loadIdentity(input.Config);if e!=nil{return nil,e};ctx,cancel:=context.WithTimeout(context.Background(),100*time.Second);defer cancel()
    switch input.Action {
    case "prepare": if input.Actor==nil || len(input.Candidates)!=0{return nil,fmt.Errorf("actor envelope required")};return prepare(ctx,input.Config,id,*input.Actor)
    case "submit": return submit(ctx,input.Config,id,input.Candidates,false)
    case "submit-pair": return submit(ctx,input.Config,id,input.Candidates,true)
    case "status": if len(input.Candidates)!=1{return nil,fmt.Errorf("one candidate required")};return status(ctx,input.Config,id,input.Candidates[0])
    case "check": for _,candidate:=range input.Candidates{if e:=validateCandidate(input.Config,id,candidate);e!=nil{return nil,e}};return map[string]any{"identity":"PASS","candidates":len(input.Candidates)},nil
    default:return nil,fmt.Errorf("unknown action")
    }
}
func main() {
    raw,e:=io.ReadAll(io.LimitReader(os.Stdin,16<<20));if e==nil{var value any;value,e=run(raw);if e==nil{if e=json.NewEncoder(os.Stdout).Encode(value);e==nil{return}}}
    fmt.Fprintln(os.Stderr,e);os.Exit(1)
}
