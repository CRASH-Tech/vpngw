package openvpn

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
)

func parseCert(data []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, errors.New("no PEM data")
	}
	return x509.ParseCertificate(blk.Bytes)
}
