package stealth

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

const (
	BindingLabel = "EXPORTER-nexus-binding-v5"
	ProofSize    = 16
	ekmLen       = 32
)

type ekmSource interface {
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
}

func ExportBinding(cs any) (ekm []byte, err error) {
	src, ok := cs.(ekmSource)
	if !ok {
		return nil, errors.New("tls state does not support exported keying material")
	}
	defer func() {
		if r := recover(); r != nil {
			ekm = nil
			err = errors.New("tls exporter unavailable in connection state")
		}
	}()
	return src.ExportKeyingMaterial(BindingLabel, nil, ekmLen)
}

func (a *Authenticator) ClientProof(ekm []byte, role byte, sid [8]byte) []byte {
	m := hmac.New(sha256.New, a.kClientProof)
	m.Write([]byte("nexus-c-v5"))
	m.Write(ekm)
	m.Write([]byte{role})
	m.Write(sid[:])
	return m.Sum(nil)[:ProofSize]
}

func (a *Authenticator) VerifyClientProof(ekm []byte, role byte, sid [8]byte, proof []byte) bool {
	return len(proof) == ProofSize && hmac.Equal(proof, a.ClientProof(ekm, role, sid))
}

func (a *Authenticator) ServerProof(ekm []byte, role byte, sid [8]byte) []byte {
	m := hmac.New(sha256.New, a.kServerProof)
	m.Write([]byte("nexus-s-v5"))
	m.Write(ekm)
	m.Write([]byte{role})
	m.Write(sid[:])
	return m.Sum(nil)[:ProofSize]
}

func (a *Authenticator) VerifyServerProof(ekm []byte, role byte, sid [8]byte, proof []byte) bool {
	return len(proof) == ProofSize && hmac.Equal(proof, a.ServerProof(ekm, role, sid))
}
