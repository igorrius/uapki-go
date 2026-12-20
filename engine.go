// Package uapki runs UAPKI, the Ukrainian PKI library (DSTU 4145, ECDSA,
// RSA; CAdES up to B-LTA; trusted lists, OCSP, CRL, time-stamps), compiled
// to WebAssembly, on wazero. No cgo: the library is embedded as uapki.wasm.
//
// An Engine is one UAPKI instance. Its methods are safe for concurrent use:
// calls are serialised, because UAPKI keeps global state (caches).
package uapki

import (
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

//go:embed uapki.wasm
var wasmBinary []byte

// compiled is shared by every Engine of the process that has no
// CompilationCacheDir. It holds uapki.wasm's machine code only while an
// Engine uses it: closing the last one frees the code, and the next New
// compiles again.
var compiled = wazero.NewCompilationCache()

// dirCaches are the on-disk compilation caches by directory.
var (
	dirCachesMu sync.Mutex
	dirCaches   = map[string]wazero.CompilationCache{}
)

func compilationCache(dir string) (wazero.CompilationCache, error) {
	if dir == "" {
		return compiled, nil
	}
	dirCachesMu.Lock()
	defer dirCachesMu.Unlock()
	if c, ok := dirCaches[dir]; ok {
		return c, nil
	}
	c, err := wazero.NewCompilationCacheWithDir(dir)
	if err != nil {
		return nil, fmt.Errorf("uapki: compilation cache: %w", err)
	}
	dirCaches[dir] = c

	return c, nil
}

// Options configure an Engine.
type Options struct {
	// Offline: UAPKI makes no network requests (no OCSP, CRL downloads or
	// time-stamps). Validation then relies on what was added with AddCRLs.
	Offline bool
	// HTTP does UAPKI's network requests (OCSP, CRL, time-stamp servers
	// named in certificates). Nil means NewHTTPClient(HTTPOptions{}), which
	// refuses loopback, private and link-local addresses.
	HTTP *http.Client
	// Init adds raw fields to UAPKI's INIT parameters (see the UAPKI
	// manual), for example "tsp" or "ocsp". Offline is set from Offline.
	Init map[string]any
	// CompilationCacheDir keeps uapki.wasm's compiled machine code in this
	// directory ("": in memory, only while an Engine runs). Compiling takes
	// about a second of CPU; with the directory an Engine started after the
	// last one closed loads the code instead. wazero keys the files by its
	// own version and the module, so a new build never loads old code.
	CompilationCacheDir string
}

// Engine is one UAPKI instance on its own wazero runtime.
type Engine struct {
	mu      sync.Mutex
	rt      wazero.Runtime
	mod     api.Module
	process api.Function
	free    api.Function
	malloc  api.Function
	jsfree  api.Function
	http    *http.Client
}

// New compiles and starts UAPKI and runs INIT.
func New(ctx context.Context, opt Options) (*Engine, error) {
	e := &Engine{http: opt.HTTP}
	if e.http == nil {
		e.http = NewHTTPClient(HTTPOptions{})
	}
	cache, err := compilationCache(opt.CompilationCacheDir)
	if err != nil {
		return nil, err
	}
	e.rt = wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithCompilationCache(cache))
	if err := e.start(ctx); err != nil {
		_ = e.rt.Close(ctx)

		return nil, err
	}
	params := map[string]any{}
	for k, v := range opt.Init {
		params[k] = v
	}
	params["offline"] = opt.Offline
	if err := e.Call(ctx, "INIT", params, nil); err != nil {
		_ = e.Close(ctx)

		return nil, fmt.Errorf("uapki: init: %w", err)
	}

	return e, nil
}

// Close stops the instance and frees its runtime.
func (e *Engine) Close(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.rt.Close(ctx); err != nil {
		return fmt.Errorf("uapki: close: %w", err)
	}

	return nil
}

// Error is a UAPKI error answer.
type Error struct {
	Method string
	Code   int
	Name   string
}

func (e *Error) Error() string {
	return fmt.Sprintf("uapki: %s: error %d %s", e.Method, e.Code, e.Name)
}

// Call runs one UAPKI method with params (marshalled to JSON) and decodes
// its "result" into result (if not nil). A UAPKI error comes back as *Error.
func (e *Engine) Call(ctx context.Context, method string, params, result any) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	return e.call(ctx, method, params, result)
}

// Process passes a raw UAPKI JSON request and returns the raw JSON answer.
func (e *Engine) Process(ctx context.Context, request []byte) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	return e.process1(ctx, request)
}

// call is Call with e.mu held.
func (e *Engine) call(ctx context.Context, method string, params, result any) error {
	req := map[string]any{"method": method}
	if params != nil {
		req["parameters"] = params
	}
	in, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("uapki: %s: %w", method, err)
	}
	out, err := e.process1(ctx, in)
	if err != nil {
		return err
	}
	var resp struct {
		ErrorCode int             `json:"errorCode"`
		Error     string          `json:"error"`
		Result    json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return fmt.Errorf("uapki: %s: bad answer: %w", method, err)
	}
	if resp.ErrorCode != 0 {
		return &Error{Method: method, Code: resp.ErrorCode, Name: resp.Error}
	}
	if result == nil || len(resp.Result) == 0 {
		return nil
	}
	if err := json.Unmarshal(resp.Result, result); err != nil {
		return fmt.Errorf("uapki: %s: bad result: %w", method, err)
	}

	return nil
}

// process1 is Process with e.mu held.
func (e *Engine) process1(ctx context.Context, request []byte) ([]byte, error) {
	p, err := e.put(ctx, request)
	if err != nil {
		return nil, err
	}
	defer e.free.Call(ctx, uint64(p)) //nolint:errcheck // nothing to do on failure
	res, err := e.process.Call(ctx, uint64(p))
	if err != nil {
		return nil, fmt.Errorf("uapki: process: %w", err)
	}
	out := uint32(res[0])
	if out == 0 {
		return nil, errors.New("uapki: process returned no answer")
	}
	defer e.jsfree.Call(ctx, uint64(out)) //nolint:errcheck // nothing to do on failure
	s, ok := readCString(e.mod.Memory(), out)
	if !ok {
		return nil, errors.New("uapki: answer out of memory bounds")
	}

	return s, nil
}

// withContent copies b into module memory for the length of one call, as
// UAPKI's {"ptr", "size"} content: a large document or revocation list is
// then not passed as base64 inside the JSON request, which the module would
// hold several times over (the request, its parsed string, the decoded
// bytes) and so grow its memory, which never shrinks, by many times b's
// size. e.mu must be held.
func (e *Engine) withContent(ctx context.Context, b []byte, call func(ref map[string]any) error) error {
	p, err := e.put(ctx, b)
	if err != nil {
		return err
	}
	defer e.free.Call(ctx, uint64(p)) //nolint:errcheck // nothing to do on failure
	var addr [4]byte                  // wasm32: UAPKI reads a big-endian uintptr_t
	binary.BigEndian.PutUint32(addr[:], p)

	return call(map[string]any{"ptr": hex.EncodeToString(addr[:]), "size": len(b)})
}

// put copies b with a trailing NUL into module memory.
func (e *Engine) put(ctx context.Context, b []byte) (uint32, error) {
	res, err := e.malloc.Call(ctx, uint64(len(b)+1))
	if err != nil {
		return 0, fmt.Errorf("uapki: malloc: %w", err)
	}
	p := uint32(res[0])
	if p == 0 {
		return 0, errors.New("uapki: out of memory")
	}
	mem := e.mod.Memory()
	if !mem.Write(p, b) || !mem.WriteByte(p+uint32(len(b)), 0) {
		return 0, errors.New("uapki: write out of memory bounds")
	}

	return p, nil
}

func readCString(m api.Memory, p uint32) ([]byte, bool) {
	size := m.Size()
	if p >= size {
		return nil, false
	}
	buf, ok := m.Read(p, size-p)
	if !ok {
		return nil, false
	}
	for i, c := range buf {
		if c == 0 {
			return append([]byte(nil), buf[:i]...), true
		}
	}

	return nil, false
}

func (e *Engine) start(ctx context.Context) error {
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, e.rt); err != nil {
		return fmt.Errorf("uapki: wasi: %w", err)
	}
	if err := instantiateEnv(ctx, e.rt); err != nil {
		return err
	}
	if err := e.instantiateHost(ctx); err != nil {
		return err
	}
	cfg := wazero.NewModuleConfig().
		WithName("uapki").
		WithStartFunctions("_initialize").
		WithRandSource(randSource{}).
		WithSysWalltime().
		WithSysNanotime()
	mod, err := e.rt.InstantiateWithConfig(ctx, wasmBinary, cfg)
	if err != nil {
		return fmt.Errorf("uapki: instantiate: %w", err)
	}
	e.mod = mod
	e.process = mod.ExportedFunction("process")
	e.free = mod.ExportedFunction("free")
	e.malloc = mod.ExportedFunction("malloc")
	e.jsfree = mod.ExportedFunction("json_free")
	if e.process == nil || e.free == nil || e.malloc == nil || e.jsfree == nil {
		return errors.New("uapki: uapki.wasm lacks an export")
	}

	return nil
}
