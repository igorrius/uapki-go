package uapki

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// Emscripten's standalone runtime imports a few file system calls that
// UAPKI never needs here (it has no file system): they all fail with ENOSYS.
const enosys = -52

func instantiateEnv(ctx context.Context, rt wazero.Runtime) error {
	b := rt.NewHostModuleBuilder("env")
	b.NewFunctionBuilder().WithFunc(func(uint32) {}).Export("emscripten_notify_memory_growth")
	b.NewFunctionBuilder().WithFunc(func(uint32) int32 { return enosys }).Export("__syscall_rmdir")
	b.NewFunctionBuilder().WithFunc(func(uint32, uint32) int32 { return enosys }).Export("__syscall_chmod")
	b.NewFunctionBuilder().WithFunc(func(uint32, uint32, uint32) int32 { return enosys }).Export("__syscall_unlinkat")
	b.NewFunctionBuilder().WithFunc(func(uint32, uint32, uint32) int32 { return enosys }).Export("__syscall_getdents64")
	b.NewFunctionBuilder().WithFunc(func(uint32, uint32, uint32, uint32) int32 { return enosys }).
		Export("__syscall_renameat")
	if _, err := b.Instantiate(ctx); err != nil {
		return fmt.Errorf("uapki: env: %w", err)
	}

	return nil
}

// maxResponse caps one HTTP answer (a CRL can be large, but not this large).
const maxResponse = 64 << 20

// instantiateHost provides uapki_host.http: one synchronous HTTP request.
// Signature (see uapkiwasm/patches/0001-host-http.patch):
//
//	uint8_t* http(const char* url, const char* method, const char* contentType,
//	              const char* authorization, const uint8_t* body, int bodyLen,
//	              int* outLen, int* outStatus)
//
// The answer body is allocated with the module's malloc; UAPKI frees it.
// outStatus 0 means the request failed.
func (e *Engine) instantiateHost(ctx context.Context) error {
	_, err := e.rt.NewHostModuleBuilder("uapki_host").NewFunctionBuilder().
		WithFunc(func(ctx context.Context, m api.Module,
			url, method, ctype, auth, body uint32, bodyLen int32, outLen, outStatus uint32,
		) uint32 {
			mem := m.Memory()
			mem.WriteUint32Le(outLen, 0)
			mem.WriteUint32Le(outStatus, 0)
			status, data := e.doHTTP(ctx, mem, url, method, ctype, auth, body, bodyLen)
			if status == 0 {
				return 0
			}
			mem.WriteUint32Le(outStatus, uint32(status))
			if len(data) == 0 {
				return 0
			}
			res, err := m.ExportedFunction("malloc").Call(ctx, uint64(len(data)))
			if err != nil || res[0] == 0 {
				mem.WriteUint32Le(outStatus, 0)

				return 0
			}
			p := uint32(res[0])
			if !mem.Write(p, data) {
				mem.WriteUint32Le(outStatus, 0)

				return 0
			}
			mem.WriteUint32Le(outLen, uint32(len(data)))

			return p
		}).Export("http").Instantiate(ctx)
	if err != nil {
		return fmt.Errorf("uapki: host: %w", err)
	}

	return nil
}

func (e *Engine) doHTTP(ctx context.Context, mem api.Memory,
	url, method, ctype, auth, body uint32, bodyLen int32,
) (int, []byte) {
	str := func(p uint32) string {
		if p == 0 {
			return ""
		}
		s, _ := readCString(mem, p)

		return string(s)
	}
	var rd io.Reader
	if bodyLen > 0 {
		b, ok := mem.Read(body, uint32(bodyLen))
		if !ok {
			return 0, nil
		}
		rd = bytes.NewReader(append([]byte(nil), b...))
	}
	req, err := http.NewRequestWithContext(ctx, str(method), str(url), rd)
	if err != nil {
		return 0, nil
	}
	if v := str(ctype); v != "" {
		req.Header.Set("Content-Type", v)
	}
	if v := str(auth); v != "" {
		req.Header.Set("Authorization", v)
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return 0, nil
	}

	return resp.StatusCode, data
}

type randSource struct{}

func (randSource) Read(p []byte) (int, error) {
	n, err := rand.Read(p)
	if err != nil {
		return n, fmt.Errorf("uapki: random: %w", err)
	}

	return n, nil
}
