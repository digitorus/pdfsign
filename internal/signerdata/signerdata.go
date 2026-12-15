// Package signerdata carries verification results from package verify to
// package pdfsign that verify does not publish on its Signer type.
package signerdata

// ByteRange returns the /ByteRange that verification validated for a
// *verify.Signer, as offset and length pairs, or nil when it validated none.
// Package verify sets it; the parameter is untyped because this package
// cannot import verify.
var ByteRange func(signer any) []int64
