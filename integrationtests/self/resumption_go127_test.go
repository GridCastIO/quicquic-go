//go:build go1.27

package self_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLargeMLDSAMTLSSessionTicketDelivery(t *testing.T) {
	notBefore := time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

	// Build a 3-cert ML-DSA-87 client chain (root -> intermediate -> leaf)
	// whose TLS 1.3 NewSessionTicket exceeds 16 KiB (~45 KiB).
	rootPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mldsa87-client-root"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootPriv.Public(), rootPriv)
	require.NoError(t, err)
	rootCert, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	intPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "mldsa87-client-intermediate"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, intPriv.Public(), rootPriv)
	require.NoError(t, err)
	intCert, err := x509.ParseCertificate(intDER)
	require.NoError(t, err)

	leafPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "mldsa87-client-leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, leafPriv.Public(), intPriv)
	require.NoError(t, err)

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(rootCert)

	serverTLSConf := getTLSConfig()
	serverTLSConf.ClientAuth = tls.RequireAndVerifyClientCert
	serverTLSConf.ClientCAs = clientCAs

	clientTLSConf := getTLSClientConfig()
	clientTLSConf.Certificates = []tls.Certificate{{
		Certificate: [][]byte{leafDER, intDER},
		PrivateKey:  leafPriv,
	}}

	testLargeMTLSSessionTicketDelivery(t, serverTLSConf, clientTLSConf)
}
