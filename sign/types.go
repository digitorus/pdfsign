package sign

import (
	"context"
	"crypto"
	"crypto/x509"
	"io"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/revocation"
	"github.com/digitorus/pkcs7"
	"github.com/mattetti/filebuffer"
)

type CatalogData struct {
	ObjectId   uint32
	RootString string
}

type TSA struct {
	URL      string
	Username string
	Password string
}

type RevocationFunction func(cert, issuer *x509.Certificate, i *revocation.InfoArchival) error

type SignData struct {
	Signature         SignDataSignature
	Signer            crypto.Signer
	DigestAlgorithm   crypto.Hash
	Certificate       *x509.Certificate
	CertificateChains [][]*x509.Certificate
	TSA               TSA
	// RevocationData is embedded using Adobe's revocation-info archival CMS
	// attribute for the legacy SubFilterAdbePKCS7Detached profile. It must remain
	// empty for SubFilterETSICAdESDetached; PAdES validation material belongs in
	// the PDF DSS dictionary at B-LT or later.
	RevocationData revocation.InfoArchival
	// RevocationFunction may populate RevocationData for the legacy profile.
	// With SubFilterETSICAdESDetached it may perform validation, but adding CRL
	// or OCSP data causes signing to fail rather than emit non-PAdES output.
	RevocationFunction RevocationFunction
	Appearance         Appearance

	// Updates contains raw byte updates for existing PDF objects.
	// The key is the object ID, use it with SignContext.UpdateObject.
	// The fluent API has no replacement for raw updates; Document.SetInfo
	// covers the document information dictionary.
	Updates map[uint32][]byte

	// Info sets entries of the document information dictionary (/Info), such
	// as Title, Author or Keywords, in the signed revision. Other entries keep
	// their value. The document needs an indirect /Info dictionary in its
	// trailer, and its object must not be in Updates.
	Info map[string]string

	// PreSignCallback is called before the signature object is written.
	// It allows adding additional objects (e.g., initials) using the SignContext.
	PreSignCallback func(context *SignContext) error

	// CompressLevel determines compression level (zlib) for stream objects.
	CompressLevel int

	// ExtraSignedAttributes lets callers append additional CMS
	// SignedAttributes (RFC 5652 §11) keyed by custom OIDs to the PKCS#7
	// signature, in addition to the active profile's library defaults. These
	// include signing-certificate-v2; the legacy profile may also include Adobe
	// RevocationData OID 1.2.840.113583.1.1.8.
	//
	// These attributes ride inside the cryptographically protected
	// SignedAttributes set, so any tampering with their values breaks
	// pkcs7.Verify. An empty slice is the default and preserves the prior
	// behavior exactly.
	ExtraSignedAttributes []pkcs7.Attribute

	// SubFilter selects the signature encoding; the zero value keeps the legacy profile.
	SubFilter SubFilter

	// Context bounds the TSA HTTP request made when TSA.URL is set. If nil,
	// context.Background() is used. Cancelling it aborts an in-flight TSA
	// request immediately.
	Context context.Context

	objectId uint32
}

// Appearance represents the appearance of the signature
type Appearance struct {
	Visible bool

	Page        uint32
	LowerLeftX  float64
	LowerLeftY  float64
	UpperRightX float64
	UpperRightY float64

	Image            []byte // Image data to use as signature appearance
	ImageAsWatermark bool   // If true, the text will be drawn over the image

	// Renderer allows providing a custom function to generate the appearance stream.
	// This is used by the pdf package to support complex appearances with multiple elements.
	Renderer func(context *SignContext, rect [4]float64) ([]byte, error)
}

type VisualSignData struct {
	pageObjectId uint32
	objectId     uint32
}

type InfoData struct {
	ObjectId uint32
}

// SubFilter names the encoding of the signature value (ISO 32000-2, table 255).
type SubFilter uint

const (
	// SubFilterAdbePKCS7Detached is the legacy /adbe.pkcs7.detached profile (default).
	SubFilterAdbePKCS7Detached SubFilter = iota

	// SubFilterETSICAdESDetached selects the /ETSI.CAdES.detached encoding and
	// the supported ETSI EN 319 142-1 construction defaults (no CMS
	// signing-time, /M entry, digest checks). Callers remain responsible for
	// keeping anything they add themselves, such as ExtraSignedAttributes,
	// within the profile.
	SubFilterETSICAdESDetached
)

//go:generate stringer -type=CertType
type CertType uint

const (
	CertificationSignature CertType = iota + 1
	ApprovalSignature
	UsageRightsSignature
	TimeStampSignature
)

//go:generate stringer -type=DocMDPPerm
type DocMDPPerm uint

const (
	DoNotAllowAnyChangesPerms DocMDPPerm = iota + 1
	AllowFillingExistingFormFieldsAndSignaturesPerms
	AllowFillingExistingFormFieldsAndSignaturesAndCRUDAnnotationsPerms
)

type SignDataSignature struct {
	CertType   CertType
	DocMDPPerm DocMDPPerm
	Info       SignDataSignatureInfo
}

type SignDataSignatureInfo struct {
	Name        string
	Location    string
	Reason      string
	ContactInfo string
	Date        time.Time
}

type SignContext struct {
	InputFile              io.ReadSeeker
	OutputFile             io.Writer
	OutputBuffer           *filebuffer.Buffer
	SignData               SignData
	CatalogData            CatalogData
	VisualSignData         VisualSignData
	InfoData               InfoData
	PDFReader              *pdf.Reader
	NewXrefStart           int64
	ByteRangeValues        []int64
	SignatureMaxLength     uint32
	SignatureMaxLengthBase uint32

	existingSignatures []SignData
	lastXrefID         uint32
	newXrefEntries     []xrefEntry
	updatedXrefEntries []xrefEntry

	// Map of Page Object ID to list of Annotation Object IDs to add.
	// This allows pre-sign callbacks to register annotations for pages that are also being modified by the signing process.
	ExtraAnnots map[uint32][]uint32

	// CompressLevel determines compression level (zlib) for stream objects.
	CompressLevel int
}
