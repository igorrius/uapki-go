package uapki

import (
	"context"
	"encoding/json"
	"errors"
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
	// SkipContent: the result leaves out the document an attached signature
	// carries (VerifyResult.Content stays empty), which UAPKI would otherwise
	// return base64-encoded in its answer.
	SkipContent bool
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
	v := r.Validation
	if v == "" {
		v = Struct
	}
	var raw json.RawMessage
	call := func(sig map[string]any) error {
		sig[keyBytes] = r.Signature

		return e.call(ctx, "VERIFY", map[string]any{
			"signature":     sig,
			"options":       map[string]any{"validationType": string(v)},
			"reportTime":    true,
			"returnContent": !r.SkipContent,
		}, &raw)
	}
	e.mu.Lock()
	var err error
	if len(r.Content) > 0 {
		err = e.withContent(ctx, r.Content, call)
	} else {
		err = call(map[string]any{})
	}
	e.mu.Unlock()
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

// RawVerifyRequest is a bare signature over content, as an X.509
// certificate, revocation list or OCSP response carries it: no CMS around it.
type RawVerifyRequest struct {
	// SignAlgo is the signature algorithm's OID (the signed structure's
	// signatureAlgorithm), for example 1.2.804.2.1.1.1.1.3.1.1 (DSTU 4145
	// with GOST 34.311) or 1.2.840.10045.4.3.2 (ECDSA with SHA-256).
	SignAlgo string
	// DigestAlgo is the hash OID for RSASSA-PSS only ("" is SHA-256).
	DigestAlgo string
	// Signature is the signature value. For DSTU 4145 that is the content of
	// the OCTET STRING inside the signatureValue BIT STRING.
	Signature []byte
	// Content is the signed bytes (a tbsCertList, tbsCertificate, ...).
	Content []byte
	// The signer's public key: a certId of a certificate in the cache, a
	// certificate (DER) or a SubjectPublicKeyInfo (DER). Exactly one.
	SignerCertID string
	SignerCert   []byte
	SignerSPKI   []byte
}

// VerifyRaw checks a bare signature and returns UAPKI's status: VALID,
// INVALID (the signature does not match), or FAILED (it could not be
// checked, for example an unsupported algorithm). The content is placed in
// the module's memory directly, not passed through the JSON request, so a
// revocation list of tens of megabytes grows the module's memory only by
// its own size.
func (e *Engine) VerifyRaw(ctx context.Context, r RawVerifyRequest) (string, error) {
	params := map[string]any{"signAlgo": r.SignAlgo}
	if r.DigestAlgo != "" {
		params["digestAlgo"] = r.DigestAlgo
	}
	key := map[string]any{}
	switch {
	case r.SignerCertID != "":
		key["certId"] = r.SignerCertID
	case len(r.SignerCert) > 0:
		key["certificate"] = r.SignerCert
	case len(r.SignerSPKI) > 0:
		key["spki"] = r.SignerSPKI
	default:
		return "", errors.New("uapki: VerifyRaw: no signer key")
	}
	if len(r.Content) == 0 {
		return "", errors.New("uapki: VerifyRaw: no content")
	}
	var res struct {
		StatusSignature string `json:"statusSignature"`
	}
	e.mu.Lock()
	err := e.withContent(ctx, r.Content, func(sig map[string]any) error {
		sig[keyBytes] = r.Signature

		return e.call(ctx, "VERIFY", map[string]any{"signature": sig, "signParams": params, "signerPubkey": key}, &res)
	})
	e.mu.Unlock()
	if err != nil {
		return "", err
	}

	return res.StatusSignature, nil
}

// Digest hashes data with hashAlgo (an OID: SHA-2, DSTU 7564 Kupyna, GOST
// 34.311 and the others UAPKI knows). The data is placed in the module's
// memory directly, not passed through the JSON request, so hashing a large
// document grows the module's memory only by the document's size.
func (e *Engine) Digest(ctx context.Context, hashAlgo string, data []byte) ([]byte, error) {
	var res struct {
		Bytes []byte `json:"bytes"`
	}
	e.mu.Lock()
	err := e.withContent(ctx, data, func(ref map[string]any) error {
		ref["hashAlgo"] = hashAlgo

		return e.call(ctx, "DIGEST", ref, &res)
	})
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}

	return res.Bytes, nil
}
