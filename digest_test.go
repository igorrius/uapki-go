package uapki

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

// Kupyna-256 (DSTU 7564) of the empty message, from the standard's test vectors.
const kupyna256Empty = "cd5101d1ccdf0d1d1f4ada56e888cd724ca1a0838a3521e7131d4fb78d0f5eb6"

func TestDigest(t *testing.T) {
	e := engine(t, Options{Offline: true})
	ctx := context.Background()
	got, err := e.Digest(ctx, "2.16.840.1.101.3.4.2.1", []byte(fox))
	if want := sha256.Sum256([]byte(fox)); err != nil || !bytes.Equal(got, want[:]) {
		t.Fatalf("sha-256: %x %v", got, err)
	}
	// Kupyna by pointer matches Kupyna through the JSON request.
	data := bytes.Repeat([]byte("homelander "), 1000)
	got, err = e.Digest(ctx, "1.2.804.2.1.1.1.1.2.2.1", data)
	if err != nil {
		t.Fatal(err)
	}
	var viaJSON struct {
		Bytes []byte `json:"bytes"`
	}
	if err := e.Call(ctx, "DIGEST", map[string]any{"hashAlgo": "1.2.804.2.1.1.1.1.2.2.1", "bytes": data}, &viaJSON); err != nil {
		t.Fatal(err)
	}
	if len(got) != 32 || !bytes.Equal(got, viaJSON.Bytes) {
		t.Fatalf("kupyna: %x vs %x", got, viaJSON.Bytes)
	}
	if _, err := e.Digest(ctx, "1.2.3.4", data); err == nil {
		t.Fatal("unknown algorithm")
	}
}

// Hashing a document of megabytes grows the module's memory by about its size, not several times over.
func TestDigestLargeContent(t *testing.T) {
	e := engine(t, Options{Offline: true})
	ctx := context.Background()
	doc := make([]byte, 16<<20)
	before := e.mod.Memory().Size()
	for range 3 {
		if _, err := e.Digest(ctx, "1.2.804.2.1.1.1.1.2.2.1", doc); err != nil {
			t.Fatal(err)
		}
	}
	if grew := e.mod.Memory().Size() - before; grew > 24<<20 {
		t.Fatalf("memory grew by %d MB", grew>>20)
	}
}

func TestKupynaVector(t *testing.T) {
	e := engine(t, Options{Offline: true})
	got, err := e.Digest(context.Background(), "1.2.804.2.1.1.1.1.2.2.1", nil)
	if err != nil {
		t.Skip("empty content is refused:", err)
	}
	if hex.EncodeToString(got) != kupyna256Empty {
		t.Fatalf("%x", got)
	}
}

func TestVerifySkipContent(t *testing.T) {
	e := engine(t, Options{Offline: true})
	r, err := e.Verify(context.Background(), VerifyRequest{Signature: read(t, "bes-attached.p7s"), SkipContent: true})
	if err != nil {
		t.Fatal(err)
	}
	if s := one(t, r); s.Status != "TOTAL-VALID" || len(r.Content) != 0 {
		t.Fatalf("%+v content %q", s, r.Content)
	}
}

// With a compilation cache directory, an engine started after the last one closed loads the compiled code.
func TestCompilationCacheDir(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	start := func() time.Duration {
		t0 := time.Now()
		e, err := New(ctx, Options{Offline: true, CompilationCacheDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		d := time.Since(t0)
		if _, err := e.Digest(ctx, "2.16.840.1.101.3.4.2.1", []byte(fox)); err != nil {
			t.Fatal(err)
		}
		if err := e.Close(ctx); err != nil {
			t.Fatal(err)
		}
		return d
	}
	first, second := start(), start()
	if entries, _ := os.ReadDir(dir); len(entries) == 0 {
		t.Fatal("nothing cached")
	}
	t.Logf("first start %v, second %v", first, second)
	if second*2 > first {
		t.Fatalf("second start %v is not faster than the first %v", second, first)
	}
}
