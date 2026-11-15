package main

import (
    "bytes"
    "context"
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/sha256"
    "crypto/tls"
    "crypto/x509"
    "crypto/x509/pkix"
    "encoding/json"
    "encoding/pem"
    "fmt"
    "math/big"
    "net"
    "os"
    "path/filepath"
    "sync"
    "testing"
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
)

func mustProto(t *testing.T,v proto.Message) []byte {t.Helper();b,e:=marshal(v);if e!=nil{t.Fatal(e)};return b}
func certFiles(t *testing.T,name string) (string,string,*Identity,tls.Certificate) {
    t.Helper();key,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if e!=nil{t.Fatal(e)}
    tmpl:=&x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:name},DNSNames:[]string{"localhost"},NotBefore:time.Now().Add(-time.Hour),NotAfter:time.Now().Add(time.Hour),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
    der,e:=x509.CreateCertificate(rand.Reader,tmpl,tmpl,&key.PublicKey,key);if e!=nil{t.Fatal(e)}
    cert,e:=x509.ParseCertificate(der);if e!=nil{t.Fatal(e)}
    certPEM:=pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der});keyDER,e:=x509.MarshalPKCS8PrivateKey(key);if e!=nil{t.Fatal(e)}
    keyPEM:=pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY",Bytes:keyDER});dir:=t.TempDir();ca,kp:=filepath.Join(dir,"cert.pem"),filepath.Join(dir,"key.pem")
    if e=os.WriteFile(ca,certPEM,0600);e!=nil{t.Fatal(e)};if e=os.WriteFile(kp,keyPEM,0600);e!=nil{t.Fatal(e)}
    creator,e:=marshal(&mb.SerializedIdentity{Mspid:name,IdBytes:certPEM});if e!=nil{t.Fatal(e)}
    pair,e:=tls.X509KeyPair(certPEM,keyPEM);if e!=nil{t.Fatal(e)}
    return ca,kp,&Identity{creator:creator,certificate:cert,key:key},pair
}
type fakePeer struct {
    pb.UnimplementedEndorserServer
    id *Identity; badHash bool; wrappedHeaderHash bool; alternate bool
    mu sync.Mutex; proposals int; block []byte
}
func (f *fakePeer) ProcessProposal(ctx context.Context,sp *pb.SignedProposal) (*pb.ProposalResponse,error) {
    f.mu.Lock();defer f.mu.Unlock();f.proposals++
    p:=new(pb.Proposal);if e:=proto.Unmarshal(sp.ProposalBytes,p);e!=nil{return nil,e}
    cpp:=new(pb.ChaincodeProposalPayload);if e:=proto.Unmarshal(p.Payload,cpp);e!=nil{return nil,e}
    invocation:=new(pb.ChaincodeInvocationSpec);if e:=proto.Unmarshal(cpp.Input,invocation);e!=nil{return nil,e}
    if invocation.ChaincodeSpec.ChaincodeId.Name=="qscc" {
        if f.block==nil{return &pb.ProposalResponse{Response:&pb.Response{Status:500,Message:"not found"}},nil}
        return &pb.ProposalResponse{Response:&pb.Response{Status:200,Payload:f.block}},nil
    }
    receipt:=[]byte(`{"id":"fixture-receipt","decision":"GRANTED"}`);if f.alternate{receipt=[]byte(`{"id":"different"}`)}
    response:=&pb.Response{Status:200,Payload:receipt}
    kvBytes,e:=marshal(&kv.KVRWSet{Reads:[]*kv.KVRead{{Key:"consent:fixture-patient",Version:&kv.Version{BlockNum:7,TxNum:2}}}});if e!=nil{return nil,e}
    results,e:=marshal(&rw.TxReadWriteSet{NsRwset:[]*rw.NsReadWriteSet{{Namespace:"receipts",Rwset:kvBytes}}});if e!=nil{return nil,e}
    action,e:=marshal(&pb.ChaincodeAction{ChaincodeId:&pb.ChaincodeID{Name:"receipts",Version:"1.11"},Response:response,Results:results});if e!=nil{return nil,e}
    // Independent fixture follows Fabric v2.5.4 protoutil/txutils.go, not the
    // candidate validator. Include only the two serialized header fields and
    // a freshly marshaled input-only ChaincodeProposalPayload.
    header:=new(cb.Header);if e:=proto.Unmarshal(p.Header,header);e!=nil{return nil,e}
    clean,e:=marshal(&pb.ChaincodeProposalPayload{Input:cpp.Input});if e!=nil{return nil,e}
    h:=sha256.New();h.Write(header.ChannelHeader);h.Write(header.SignatureHeader);h.Write(clean)
    proposalHash:=h.Sum(nil);if f.badHash{proposalHash=hash(sp.ProposalBytes)};if f.wrappedHeaderHash{proposalHash=hash(join(p.Header,clean))}
    payload,e:=marshal(&pb.ProposalResponsePayload{ProposalHash:proposalHash,Extension:action});if e!=nil{return nil,e}
    signature,e:=f.id.sign(join(payload,f.id.creator));if e!=nil{return nil,e}
    return &pb.ProposalResponse{Response:response,Payload:payload,Endorsement:&pb.Endorsement{Endorser:f.id.creator,Signature:signature}},nil
}
type fakeOrderer struct {ob.UnimplementedAtomicBroadcastServer;mu sync.Mutex;envelopes []*cb.Envelope; gate chan struct{};fail bool}
func (f *fakeOrderer) Broadcast(stream ob.AtomicBroadcast_BroadcastServer) error {
    env,e:=stream.Recv();if e!=nil{return e};f.mu.Lock();f.envelopes=append(f.envelopes,env);count:=len(f.envelopes);f.mu.Unlock()
    if f.gate!=nil {if count==2{close(f.gate)};select{case <-f.gate:case <-stream.Context().Done():return stream.Context().Err()}}
    if f.fail{return fmt.Errorf("fixture: stream lost after receipt")}
    return stream.Send(&ob.BroadcastResponse{Status:cb.Status_SUCCESS})
}
func server(t *testing.T,pair tls.Certificate,register func(*grpc.Server)) string {
    t.Helper();listener,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
    srv:=grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates:[]tls.Certificate{pair},MinVersion:tls.VersionTLS12})));register(srv)
    go func(){_ = srv.Serve(listener)}();t.Cleanup(srv.Stop);return listener.Addr().String()
}
func harness(t *testing.T) (Config,*Identity,[]*fakePeer,*fakeOrderer) {
    t.Helper();ca,kp,id,_:=certFiles(t,"Org1MSP");c:=Config{Channel:"mychannel",Chaincode:"receipts",MSP:"Org1MSP",Certificate:ca,Key:kp,GatewayPin:digest(id.certificate.Raw)}
    peers:=[]*fakePeer{}
    for i:=1;i<=3;i++ {name:=fmt.Sprintf("Org%dMSP",i);ca,_,peerID,pair:=certFiles(t,name);f:=&fakePeer{id:peerID};endpoint:=server(t,pair,func(s *grpc.Server){pb.RegisterEndorserServer(s,f)});peers=append(peers,f);c.Peers=append(c.Peers,Endpoint{Address:endpoint,CA:ca,MSP:name,ServerName:"localhost"})}
    ca,_,_,pair:=certFiles(t,"orderer");orderer:=&fakeOrderer{};address:=server(t,pair,func(s *grpc.Server){ob.RegisterAtomicBroadcastServer(s,orderer)});c.Orderer=Endpoint{Address:address,CA:ca,ServerName:"localhost"}
    loaded,e:=loadIdentity(c);if e!=nil{t.Fatal(e)};return c,loaded,peers,orderer
}
func candidate(t *testing.T,c Config,id *Identity) Candidate {
    t.Helper();value,e:=prepare(context.Background(),c,id,ActorEnvelope{Body:`{"schema":"EAL_SIGNED_REQUEST_V1","patientPseudoId":"fixture-patient","operation":"ACCESS_EVALUATE"}`,Signature:"fixture-actor-proof"});if e!=nil{t.Fatal(e)};return *value
}
func TestEndorsementPreparationDoesNotBroadcast(t *testing.T) {
    c,id,peers,orderer:=harness(t);value:=candidate(t,c,id)
    if e:=validateCandidate(c,id,value);e!=nil{t.Fatal(e)}
    for _,p:=range peers {if p.proposals!=1{t.Fatal("each endorser must see the same proposal")}}
    if len(orderer.envelopes)!=0{t.Fatal("preparation broadcast a transaction")}
    var decoded Candidate;raw,e:=json.Marshal(value);if e!=nil{t.Fatal(e)};if e=readJSON(raw,&decoded);e!=nil{t.Fatal(e)};if !bytes.Equal(decoded.Envelope,value.Envelope){t.Fatal("candidate persistence changed envelope bytes")}
}
func TestLegacyWholeProposalHashIsRejected(t *testing.T) {c,id,peers,_:=harness(t);peers[1].badHash=true;if _,e:=prepare(context.Background(),c,id,ActorEnvelope{Body:`{"schema":"EAL_SIGNED_REQUEST_V1","patientPseudoId":"fixture-patient","operation":"ACCESS_EVALUATE"}`});e==nil{t.Fatal("wrong proposal hash accepted")}}
func TestSerializedHeaderWrapperHashIsRejected(t *testing.T) {c,id,peers,_:=harness(t);peers[1].wrappedHeaderHash=true;if _,e:=prepare(context.Background(),c,id,ActorEnvelope{Body:`{"schema":"EAL_SIGNED_REQUEST_V1","patientPseudoId":"fixture-patient","operation":"ACCESS_EVALUATE"}`});e==nil{t.Fatal("wrapped Header hash accepted")}}
func TestTransientDataIsExcludedFromProposalHash(t *testing.T) {c,id,peers,_:=harness(t);p,sp,_,e:=proposal(id,c,"receipts",[]string{"SubmitSignedRequest","fixture","signature"});if e!=nil{t.Fatal(e)};cpp:=new(pb.ChaincodeProposalPayload);if e=proto.Unmarshal(p.Payload,cpp);e!=nil{t.Fatal(e)};cpp.TransientMap=map[string][]byte{"fixture-secret":[]byte("must-not-enter-transaction")};p.Payload=mustProto(t,cpp);sp.ProposalBytes=mustProto(t,p);sp.Signature,e=id.sign(sp.ProposalBytes);if e!=nil{t.Fatal(e)};response,e:=peers[0].ProcessProposal(context.Background(),sp);if e!=nil{t.Fatal(e)};if e=validateResponse(p,response,"Org1MSP");e!=nil{t.Fatal(e)}}
func TestDifferentEndorsementSimulationsAreRejected(t *testing.T) {c,id,peers,_:=harness(t);peers[2].alternate=true;if _,e:=prepare(context.Background(),c,id,ActorEnvelope{Body:`{"schema":"EAL_SIGNED_REQUEST_V1","patientPseudoId":"fixture-patient","operation":"CONSENT_REVOKE"}`});e==nil{t.Fatal("different simulation accepted")}}
func TestCandidateTamperingCannotBeBroadcast(t *testing.T) {c,id,_,orderer:=harness(t);value:=candidate(t,c,id);value.Envelope[len(value.Envelope)-1]^=1;if _,e:=submit(context.Background(),c,id,[]Candidate{value},false);e==nil{t.Fatal("tampered envelope accepted")};if len(orderer.envelopes)!=0{t.Fatal("tampered envelope sent")}}
func TestConcurrentPairUsesTwoBroadcastsWithoutCommitWait(t *testing.T) {c,id,_,orderer:=harness(t);a,b:=candidate(t,c,id),candidate(t,c,id);orderer.gate=make(chan struct{});ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel();results,e:=submit(ctx,c,id,[]Candidate{a,b},true);if e!=nil{t.Fatal(e)};if len(results)!=2 || results[0].Status!="SUCCESS" || results[1].Status!="SUCCESS"{t.Fatalf("pair not released together: %+v",results)};if len(orderer.envelopes)!=2{t.Fatal("pair broadcast count differs")}}
func TestLostBroadcastReplyIsUnknownAndNeverRetried(t *testing.T) {c,id,_,orderer:=harness(t);value:=candidate(t,c,id);orderer.fail=true;results,e:=submit(context.Background(),c,id,[]Candidate{value},false);if e!=nil{t.Fatal(e)};if len(results)!=1 || results[0].Status!="UNKNOWN" || len(orderer.envelopes)!=1{t.Fatal("lost acknowledgement was retried or declared committed")}}
func TestStatusChecksExactEnvelopeAndNativeInvalidFlag(t *testing.T) {
    c,id,peers,_:=harness(t);value:=candidate(t,c,id)
    block:=&cb.Block{Header:&cb.BlockHeader{Number:42},Data:&cb.BlockData{Data:[][]byte{value.Envelope}},Metadata:&cb.BlockMetadata{Metadata:[][]byte{nil,nil,{byte(pb.TxValidationCode_MVCC_READ_CONFLICT)}}}}
    peers[0].mu.Lock();peers[0].block=mustProto(t,block);peers[0].mu.Unlock();result,e:=status(context.Background(),c,id,value);if e!=nil{t.Fatal(e)}
    if result["validationName"]!="MVCC_READ_CONFLICT" || result["observed"]!=true || result["block"]!=uint64(42){t.Fatalf("wrong native status: %+v",result)}
    env:=new(cb.Envelope);if e=proto.Unmarshal(value.Envelope,env);e!=nil{t.Fatal(e)};env.Signature=[]byte("changed");block.Data.Data[0]=mustProto(t,env);peers[0].mu.Lock();peers[0].block=mustProto(t,block);peers[0].mu.Unlock()
    if _,e=status(context.Background(),c,id,value);e==nil{t.Fatal("different envelope accepted as original candidate")}
}
func TestMissingTransactionIsNotADeclaredFailureOrSuccess(t *testing.T) {c,id,_,_:=harness(t);value:=candidate(t,c,id);result,e:=status(context.Background(),c,id,value);if e!=nil{t.Fatal(e)};if result["observed"]!=false || result["validationName"]!=nil{t.Fatal("not found query invented validation status")}}
func TestGatewayPinAndEndorserOrganizationsAreEnforced(t *testing.T) {c,_,_,_:=harness(t);c.GatewayPin=string(bytes.Repeat([]byte{'0'},64));if _,e:=loadIdentity(c);e==nil{t.Fatal("wrong pin accepted")};raw,e:=os.ReadFile(c.Certificate);if e!=nil{t.Fatal(e)};p,_:=pem.Decode(raw);c.GatewayPin=digest(p.Bytes);c.Peers[2].MSP=c.Peers[0].MSP;if _,e:=loadIdentity(c);e==nil{t.Fatal("duplicate MSP accepted")}}

func pythonRoundTrip(t *testing.T,candidate Candidate) Candidate {
    t.Helper();raw,e:=json.Marshal(candidate);if e!=nil{t.Fatal(e)};var data any
    // A generic JSON map (as used by Python json.loads/json.dumps) changes
    // object ordering and adds insignificant whitespace inside RawMessage.
    if e=json.Unmarshal(raw,&data);e!=nil{t.Fatal(e)};raw,e=json.MarshalIndent(data,"","  ");if e!=nil{t.Fatal(e)}
    var result Candidate;if e=readJSON(raw,&result);e!=nil{t.Fatal(e)};return result
}
func TestPythonJSONRoundTripPreservesSignedEnvelopeAndCanBroadcast(t *testing.T) {
    c,id,_,orderer:=harness(t);original:=candidate(t,c,id);roundtrip:=pythonRoundTrip(t,original)
    if bytes.Equal(original.Receipt,roundtrip.Receipt){t.Fatal("fixture must reproduce the old byte-comparison failure")}
    if !bytes.Equal(original.Envelope,roundtrip.Envelope) || !bytes.Equal(original.ReceiptPayload,roundtrip.ReceiptPayload){t.Fatal("signed/native bytes changed")}
    results,e:=submit(context.Background(),c,id,[]Candidate{roundtrip},false);if e!=nil{t.Fatal(e)}
    if len(results)!=1 || results[0].Status!="SUCCESS" || len(orderer.envelopes)!=1{t.Fatal("JSON roundtrip blocked the valid broadcast")}
}
func TestPythonJSONRoundTripStillRejectsAlteredReceiptBeforeBroadcast(t *testing.T) {
    c,id,_,orderer:=harness(t);value:=pythonRoundTrip(t,candidate(t,c,id));value.Receipt=[]byte(`{"decision":"DENIED","id":"fixture-receipt"}`)
    if _,e:=submit(context.Background(),c,id,[]Candidate{value},false);e==nil{t.Fatal("altered receipt projection accepted")};if len(orderer.envelopes)!=0{t.Fatal("altered projection broadcast")}
}
func TestNativeReceiptBase64MustMatchEndorsedPayloadExactly(t *testing.T) {
    c,id,_,orderer:=harness(t);value:=pythonRoundTrip(t,candidate(t,c,id));value.ReceiptPayload=append(value.ReceiptPayload,' ')
    if _,e:=submit(context.Background(),c,id,[]Candidate{value},false);e==nil{t.Fatal("altered raw receipt copy accepted")};if len(orderer.envelopes)!=0{t.Fatal("altered native bytes broadcast")}
}
func TestReceiptComparisonRejectsDuplicatePropertiesAndChangedStrings(t *testing.T) {
    good:=[]byte(`{"id":"x","snapshot":"{\"version\":4}","valid":true}`)
    for _,bad:=range []string{`{"id":"x","id":"x","snapshot":"{\"version\":4}","valid":true}`,`{"id":"x","snapshot":"{ \"version\":4}","valid":true}`,`{"id":"x","snapshot":"{\"version\":4}","valid":1}`,`[]`,`{"id":"x"} {"id":"x"}`} {
        if sameReceiptJSON(good,[]byte(bad)){t.Fatalf("receipt projection change accepted: %s",bad)}
    }
}
