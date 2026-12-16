package uapki

import (
	"context"
	"encoding/json"
	"fmt"
)

const keyBytes = "bytes"

// AddCerts adds certificates (DER) to the cache: CA, OCSP and TSA
// certificates of the chains to validate. Trusted roots come from the
// trusted list (AddTrustList) or Options.Init "certCache.trustedCerts".
func (e *Engine) AddCerts(ctx context.Context, certs ...[]byte) error {
	return e.Call(ctx, "ADD_CERT", map[string]any{"certificates": certs}, nil)
}

// AddCRL adds a certificate revocation list (DER) to the cache.
func (e *Engine) AddCRL(ctx context.Context, crl []byte) error {
	return e.Call(ctx, "ADD_CRL", map[string]any{keyBytes: crl}, nil)
}

// TrustList is what ADD_TRUST_LIST reports about a trusted list.
type TrustList struct {
	ListID            string   `json:"listId"`
	Type              string   `json:"type"`
	Territory         string   `json:"territory"`
	SequenceNumber    int      `json:"sequenceNumber"`
	ListIssueDateTime string   `json:"listIssueDateTime"`
	NextUpdate        string   `json:"nextUpdate"`
	CountProviders    int      `json:"countProviders"`
	CountServices     int      `json:"countServices"`
	CountCerts        int      `json:"countCerts"`
	CountTrustedCerts int      `json:"countTrustedCerts"`
	Warnings          []string `json:"warnings"`
}

// AddTrustList adds a trusted list (ETSI TS 119 612 XML), for example the
// Ukrainian list of qualified providers. Its signer certificate must be
// known as a trusted-list signer (Options.Init "trustListCache").
func (e *Engine) AddTrustList(ctx context.Context, xml []byte) (*TrustList, error) {
	var tl TrustList
	if err := e.Call(ctx, "ADD_TRUST_LIST", map[string]any{keyBytes: xml}, &tl); err != nil {
		return nil, err
	}

	return &tl, nil
}

// Validation is how deep Verify checks a signature.
type Validation string

const (
	// Struct checks the signature itself, its signed attributes and
	// time-stamps, not the certificates.
	Struct Validation = "STRUCT"
	// Chain also builds the certificate chain to a trusted root.
	Chain Validation = "CHAIN"
	// Full also checks every certificate was valid when the signature was
	// made (OCSP or CRL).
	Full Validation = "FULL"
	// FullETSI is Full with an ETSI EN 319 102-1 report.
	FullETSI Validation = "FULL-ETSI"
)

// VerifyRequest is one CMS/CAdES signature to verify.
type VerifyRequest struct {
	// Signature is the .p7s (DER).
	Signature []byte
	// Content is the signed document for a detached signature; empty when
	// the signature carries the document.
	Content []byte
	// Validation defaults to Struct.
	Validation Validation
}

// SignatureInfo is the result for one signer.
type SignatureInfo struct {
	SignerCertID string `json:"signerCertId"`
	// Format: CMS, CAdES-BES, CAdES-T, CAdES-B-LT, CAdES-B-LTA, ...
	Format string `json:"signatureFormat"`
	// Status: TOTAL-VALID, TOTAL-FAILED, INDETERMINATE.
	Status            string          `json:"status"`
	ValidSignatures   bool            `json:"validSignatures"`
	ValidDigests      bool            `json:"validDigests"`
	StatusSignature   string          `json:"statusSignature"`
	StatusDigest      string          `json:"statusMessageDigest"`
	SigningTime       string          `json:"signingTime"`
	BestSignatureTime string          `json:"bestSignatureTime"`
	SignAlgo          string          `json:"signAlgo"`
	DigestAlgo        string          `json:"digestAlgo"`
	Warnings          []string        `json:"warnings"`
	Raw               json.RawMessage `json:"-"`
}

// VerifyResult is the result of Verify.
type VerifyResult struct {
	// Content is the signed document as the signature carries it (empty for
	// a detached signature).
	Content    []byte
	Signatures []SignatureInfo
	// Raw is UAPKI's whole answer (chains, reports, expected certificates).
	Raw json.RawMessage
}

// Verify checks a CMS/CAdES signature.
func (e *Engine) Verify(ctx context.Context, r VerifyRequest) (*VerifyResult, error) {
	sig := map[string]any{keyBytes: r.Signature}
	if len(r.Content) > 0 {
		sig["content"] = r.Content
	}
	v := r.Validation
	if v == "" {
		v = Struct
	}
	var raw json.RawMessage
	err := e.Call(ctx, "VERIFY", map[string]any{
		"signature":  sig,
		"options":    map[string]any{"validationType": string(v)},
		"reportTime": true,
	}, &raw)
	if err != nil {
		return nil, err
	}
	var res struct {
		Content struct {
			Bytes []byte `json:"bytes"`
		} `json:"content"`
		SignatureInfos []json.RawMessage `json:"signatureInfos"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("uapki: VERIFY: bad result: %w", err)
	}
	out := &VerifyResult{Content: res.Content.Bytes, Raw: raw}
	for _, si := range res.SignatureInfos {
		var s SignatureInfo
		if err := json.Unmarshal(si, &s); err != nil {
			return nil, fmt.Errorf("uapki: VERIFY: bad signature info: %w", err)
		}
		s.Raw = si
		out.Signatures = append(out.Signatures, s)
	}

	return out, nil
}

// CertInfo returns UAPKI's description of a certificate (by its DER bytes
// or by a certId from a VerifyResult), as raw JSON: subject, issuer,
// validity, extensions, trust services.
func (e *Engine) CertInfo(ctx context.Context, certID string, der []byte) (json.RawMessage, error) {
	p := map[string]any{}
	if certID != "" {
		p["certId"] = certID
	} else {
		p[keyBytes] = der
	}
	var raw json.RawMessage
	if err := e.Call(ctx, "CERT_INFO", p, &raw); err != nil {
		return nil, err
	}

	return raw, nil
}
