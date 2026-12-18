package uapki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// tbsAndSignature splits a DER certificate into its signed part, its
// signature algorithm and its signature value.
func tbsAndSignature(t *testing.T, der []byte) (tbs []byte, alg string, sig []byte) {
	t.Helper()
	var c struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		t.Fatal(err)
	}
	return c.TBS.FullBytes, c.Alg.Algorithm.String(), c.Sig.Bytes
}

func TestVerifyRawDSTU(t *testing.T) {
	e := engine(t, Options{Offline: true})
	ctx := context.Background()
	tbs, alg, sig := tbsAndSignature(t, read(t, "certs/diia-test-sign-7775603.cer"))
	var inner []byte // DSTU 4145: an OCTET STRING inside the BIT STRING
	if _, err := asn1.Unmarshal(sig, &inner); err != nil {
		t.Fatal(err)
	}
	ca := read(t, "certs/diia-CA-05E19E2CD92EA2990100000001000000E1000000.cer")
	st, err := e.VerifyRaw(ctx, RawVerifyRequest{SignAlgo: alg, Signature: inner, Content: tbs, SignerCert: ca})
	if err != nil || st != "VALID" {
		t.Fatalf("issuer's signature: %s %v", st, err)
	}
	tbs[len(tbs)-1] ^= 1
	st, err = e.VerifyRaw(ctx, RawVerifyRequest{SignAlgo: alg, Signature: inner, Content: tbs, SignerCert: ca})
	if err != nil || st != "INVALID" {
		t.Fatalf("changed content: %s %v", st, err)
	}
}

func TestVerifyRawLargeContent(t *testing.T) {
	e := engine(t, Options{Offline: true})
	ctx := context.Background()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	ca, _ := x509.ParseCertificate(caDER)
	list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour)}
	for i := range 100000 { // ~4 MB
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: big.NewInt(int64(1000000 + i)), RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	crl, _ := x509.ParseRevocationList(der)
	req := RawVerifyRequest{SignAlgo: "1.2.840.10045.4.3.2", Signature: crl.Signature,
		Content: crl.RawTBSRevocationList, SignerSPKI: ca.RawSubjectPublicKeyInfo}
	st, err := e.VerifyRaw(ctx, req)
	if err != nil || st != "VALID" {
		t.Fatalf("%s %v", st, err)
	}
	before := e.mod.Memory().Size()
	for range 5 { // the content is freed after each call: memory does not keep growing
		if st, err := e.VerifyRaw(ctx, req); err != nil || st != "VALID" {
			t.Fatalf("%s %v", st, err)
		}
	}
	if after := e.mod.Memory().Size(); after > before {
		t.Fatalf("memory grew from %d to %d", before, after)
	}
	if grown := before; grown > 64<<20 {
		t.Fatalf("module memory %d MB for a %d MB list", grown>>20, len(der)>>20)
	}
	if _, err := e.VerifyRaw(ctx, RawVerifyRequest{SignAlgo: "1.2.840.10045.4.3.2", Content: []byte("x")}); err == nil {
		t.Fatal("no key accepted")
	}
}
