package uapki

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// ETSI EN 319 412-5 QC statements.
const (
	qcCompliance = "0.4.0.1862.1.1" // the certificate is qualified
	qcSSCD       = "0.4.0.1862.1.4" // the key is on a qualified device (QSCD)
)

// Cert is the part of a certificate a signature check needs: who signed.
type Cert struct {
	// Subject attributes by short name: CN, SURNAME, GIVENNAME, SERIALNUMBER, O, ...
	Subject   map[string]string
	NotBefore string
	NotAfter  string
	// DRFO is the person's tax number (РНОКПП) from subjectDirectoryAttributes;
	// EDRPOU is the legal entity's code. Empty when absent.
	DRFO   string
	EDRPOU string
	// Qualified: the QcCompliance statement is present. QSCD: the key is on
	// a qualified signature creation device. Both together: a КЕП.
	Qualified bool
	QSCD      bool
	Raw       json.RawMessage
}

// TaxID returns the signer's personal tax number: DRFO, or the number in a
// "TINUA-<n>" subject serial number (the newer form). Empty if none.
func (c *Cert) TaxID() string {
	if c.DRFO != "" {
		return c.DRFO
	}
	if s, ok := strings.CutPrefix(c.Subject["SERIALNUMBER"], "TINUA-"); ok {
		return s
	}

	return ""
}

// Cert describes a certificate by certId (from SignatureInfo.SignerCertID)
// or by its DER bytes.
func (e *Engine) Cert(ctx context.Context, certID string, der []byte) (*Cert, error) {
	raw, err := e.CertInfo(ctx, certID, der)
	if err != nil {
		return nil, err
	}

	return parseCert(raw)
}

func parseCert(raw json.RawMessage) (*Cert, error) {
	var ci struct {
		Subject  map[string]any `json:"subject"`
		Validity struct {
			NotBefore string `json:"notBefore"`
			NotAfter  string `json:"notAfter"`
		} `json:"validity"`
		Extensions []struct {
			ExtnID  string          `json:"extnId"`
			Decoded json.RawMessage `json:"decoded"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(raw, &ci); err != nil {
		return nil, fmt.Errorf("uapki: CERT_INFO: bad result: %w", err)
	}
	c := &Cert{Subject: map[string]string{}, NotBefore: ci.Validity.NotBefore, NotAfter: ci.Validity.NotAfter, Raw: raw}
	for k, v := range ci.Subject {
		if s, ok := v.(string); ok {
			c.Subject[k] = s
		}
	}
	for _, x := range ci.Extensions {
		var d struct {
			Value struct {
				QC []struct {
					ID string `json:"statementId"`
				} `json:"qcStatements"`
				DRFO   string `json:"DRFO"`   //nolint:tagliatelle // UAPKI's names
				EDRPOU string `json:"EDRPOU"` //nolint:tagliatelle // UAPKI's names
			} `json:"value"`
		}
		if len(x.Decoded) == 0 || json.Unmarshal(x.Decoded, &d) != nil {
			continue
		}
		switch x.ExtnID {
		case "1.3.6.1.5.5.7.1.3":
			for _, s := range d.Value.QC {
				switch s.ID {
				case qcCompliance:
					c.Qualified = true
				case qcSSCD:
					c.QSCD = true
				}
			}
		case "2.5.29.9":
			c.DRFO, c.EDRPOU = d.Value.DRFO, d.Value.EDRPOU
		}
	}

	return c, nil
}
