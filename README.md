# uapki-go

Ukrainian qualified electronic signatures (КЕП) for Go, without cgo.

[UAPKI](https://github.com/specinfo-ua/UAPKI) (DSTU 4145, ECDSA, RSA; CMS/CAdES
up to B-LTA; trusted lists, OCSP, CRL, time-stamps; a state expertise
conclusion) compiled to WebAssembly and run on [wazero](https://wazero.io).
The module is embedded as `uapki.wasm`, so `go build` needs no C toolchain.

```go
e, err := uapki.New(ctx, uapki.Options{})
defer e.Close(ctx)

_ = e.AddCerts(ctx, caCerts...)       // or e.AddTrustList(ctx, tslXML)
r, err := e.Verify(ctx, uapki.VerifyRequest{
	Signature:  p7s,
	Content:    pdf, // for a detached signature
	Validation: uapki.Full,
})
for _, s := range r.Signatures {
	c, _ := e.Cert(ctx, s.SignerCertID, nil)
	fmt.Println(s.Status, s.BestSignatureTime, c.Subject["CN"], c.TaxID(), c.Qualified && c.QSCD)
}
```

A bare signature (an X.509 certificate's, a revocation list's, an OCSP
response's) is checked with `e.VerifyRaw`, and data is hashed with
`e.Digest` (SHA-2, DSTU 7564 Kupyna and the rest). `Verify`, `VerifyRaw` and
`Digest` place the content in the module's memory directly rather than as
base64 in the JSON request, so a large document or revocation list grows the
module's memory (which never shrinks while the engine runs) only by its own
size. `VerifyRequest.SkipContent` keeps an attached signature's document out
of the answer.

Compiling `uapki.wasm` takes about a second of CPU. Engines of one process
share the compiled code while one runs; `Options.CompilationCacheDir` keeps it
on disk, so an engine started again after the last one closed (to give its
memory back) loads it instead of compiling.

Every UAPKI method is reachable with `e.Call(ctx, "METHOD", params, &result)`
or raw JSON with `e.Process`. See the UAPKI programmer's manual in
`uapkiwasm/UAPKI/doc`.

## Network

UAPKI's HTTP requests (OCSP, CRL, time-stamp servers named in certificates)
go to the Go host. The default client (`NewHTTPClient`) only reaches public
addresses: the URLs come from certificates inside signatures, which anyone
can make, so a crafted signature must not make your server call its own
network. `Options.Offline` turns the network off.

## How it is built

`scripts/build-wasm.sh` builds `uapki.wasm` from the `uapkiwasm/UAPKI`
submodule with a pinned Emscripten, as a standalone module whose HTTP is the
import `uapki_host.http` (`uapkiwasm/patches`). The build is reproducible;
the `wasm` workflow rebuilds it whenever the sources change and fails unless
the committed binary matches.

An Engine serialises its calls (UAPKI keeps global caches); the compiled
module is shared by all Engines of a process.

## License

BSD 2-Clause, like UAPKI. See LICENSE and NOTICE.
