package uapki

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// engine starts an offline Engine with the test CA certificates.
func engine(t *testing.T, opt Options) *Engine {
	t.Helper()
	ctx := context.Background()
	e, err := New(ctx, opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(ctx) })
	files, _ := filepath.Glob("testdata/certs/*.cer")
	var certs [][]byte
	for _, f := range files {
		b, _ := os.ReadFile(f)
		certs = append(certs, b)
	}
	if err := e.AddCerts(ctx, certs...); err != nil {
		t.Fatal(err)
	}
	return e
}

const fox = "The quick brown fox jumps over the lazy dog"

func one(t *testing.T, r *VerifyResult) SignatureInfo {
	t.Helper()
	if len(r.Signatures) != 1 {
		t.Fatalf("signatures: %d", len(r.Signatures))
	}
	return r.Signatures[0]
}

func TestVerifyAttached(t *testing.T) {
	e := engine(t, Options{Offline: true})
	ctx := context.Background()
	for _, tc := range []struct{ file, format string }{
		{"bes-attached.p7s", "CAdES-BES"},
		{"bes-attrs-attached.p7s", "CAdES-BES"},
		{"t-attached.p7s", "CAdES-T"},
	} {
		r, err := e.Verify(ctx, VerifyRequest{Signature: read(t, tc.file)})
		if err != nil {
			t.Fatal(tc.file, err)
		}
		s := one(t, r)
		if s.Status != "TOTAL-VALID" || !s.ValidSignatures || !s.ValidDigests || s.Format != tc.format {
			t.Fatalf("%s: %+v", tc.file, s)
		}
		if string(r.Content) != fox {
			t.Fatalf("%s: content %q", tc.file, r.Content)
		}
	}
}

func TestVerifyDetached(t *testing.T) {
	e := engine(t, Options{Offline: true})
	ctx := context.Background()
	sig := read(t, "bes-detached.p7s")
	r, err := e.Verify(ctx, VerifyRequest{Signature: sig, Content: []byte(fox)})
	if err != nil {
		t.Fatal(err)
	}
	if s := one(t, r); s.Status != "TOTAL-VALID" {
		t.Fatalf("%+v", s)
	}

	// The same signature over another document must not pass.
	r, err = e.Verify(ctx, VerifyRequest{Signature: sig, Content: []byte(fox + ".")})
	if err == nil {
		if s := one(t, r); s.Status == "TOTAL-VALID" || s.ValidDigests {
			t.Fatalf("changed content accepted: %+v", s)
		}
	}
}

func TestVerifyArchiveTimeStamp(t *testing.T) {
	e := engine(t, Options{Offline: true})
	ctx := context.Background()
	r, err := e.Verify(ctx, VerifyRequest{Signature: read(t, "atsv2-detached.p7s"), Content: read(t, "test-fox.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if s := one(t, r); !s.ValidSignatures || !s.ValidDigests {
		t.Fatalf("%+v", s)
	}
}

func TestFullValidationOfExpiredCertWithoutTimeStamp(t *testing.T) {
	e := engine(t, Options{Offline: true})
	r, err := e.Verify(context.Background(), VerifyRequest{Signature: read(t, "bes-attached.p7s"), Validation: Full})
	if err != nil {
		t.Fatal(err)
	}
	s := one(t, r)
	if s.Status == "TOTAL-VALID" {
		t.Fatalf("expired signer without a time-stamp passed: %+v", s)
	}
	if !strings.Contains(strings.Join(s.Warnings, "\n"), "EXPIRED") {
		t.Fatalf("no expiry warning: %v", s.Warnings)
	}
}

func TestSignerCert(t *testing.T) {
	e := engine(t, Options{Offline: true})
	ctx := context.Background()
	r, err := e.Verify(ctx, VerifyRequest{Signature: read(t, "bes-attached.p7s")})
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.Cert(ctx, one(t, r).SignerCertID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject["CN"] != "ДП ДІЯ (Тестування)" || c.EDRPOU != "43395033" || !c.Qualified {
		t.Fatalf("%+v", c)
	}
	if c.TaxID() != "" {
		t.Fatalf("a legal entity has no personal tax number: %q", c.TaxID())
	}
	if (&Cert{Subject: map[string]string{"SERIALNUMBER": "TINUA-1234567890"}}).TaxID() != "1234567890" {
		t.Fatal("TINUA serial number")
	}
}

func TestBadInput(t *testing.T) {
	e := engine(t, Options{Offline: true})
	_, err := e.Verify(context.Background(), VerifyRequest{Signature: []byte("not a signature")})
	var ue *Error
	if !errors.As(err, &ue) || ue.Code == 0 {
		t.Fatalf("want a UAPKI error, got %v", err)
	}
}

func TestConcurrentUse(t *testing.T) {
	e := engine(t, Options{Offline: true})
	sig := read(t, "bes-attached.p7s")
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				r, err := e.Verify(context.Background(), VerifyRequest{Signature: sig})
				if err != nil || one(t, r).Status != "TOTAL-VALID" {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
}

// recorder answers every request with 404 and remembers its URL.
type recorder struct {
	mu   sync.Mutex
	urls []string
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.urls = append(r.urls, req.Method+" "+req.URL.String())
	r.mu.Unlock()
	return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: req}, nil
}

func TestOnlineValidationGoesThroughHost(t *testing.T) {
	rec := &recorder{}
	e := engine(t, Options{HTTP: &http.Client{Transport: rec}})
	r, err := e.Verify(context.Background(), VerifyRequest{Signature: read(t, "t-attached.p7s"), Validation: Full})
	if err != nil {
		t.Fatal(err)
	}
	if s := one(t, r); s.Status == "TOTAL-VALID" {
		t.Fatalf("valid without any certificate status: %+v", s)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	joined := strings.Join(rec.urls, "\n")
	if !strings.Contains(joined, "/services/ocsp/") && !strings.Contains(joined, ".crl") {
		t.Fatalf("no OCSP or CRL request went through the host: %v", rec.urls)
	}
}

func TestHTTPClientRefusesPrivateAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()

	_, err := NewHTTPClient(HTTPOptions{}).Get(srv.URL)
	if !errors.Is(err, ErrAddressNotAllowed) {
		t.Fatalf("loopback reached: %v", err)
	}
	resp, err := NewHTTPClient(HTTPOptions{AllowPrivate: true}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}
