package stealth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"time"
)

const (
	TokenSize        = 32
	MaxClockSkew     = 300 // ±5m tolerance for VPS/mobile clock drift
	maxReplayEntries = 100_000
)

var (
	ErrInvalidFormat = errors.New("invalid token format")
	ErrExpiredToken  = errors.New("token timestamp outside allowed window")
	ErrReplayAttack  = errors.New("replayed nonce detected")
	ErrInvalidHMAC   = errors.New("hmac verification failed")
)

// Authenticator provides HKDF-separated keys for:
//   - Indistinguishable 32-byte ClientHello.SessionID tokens:
//     [0:16]  random 128-bit nonce
//     [16:20] uint32(unix_ts) XOR HMAC(kMask, nonce)[:4]  (zero static 0x6B byte!)
//     [20:32] HMAC(kToken, nonce || maskedTs)[:12]
//   - Mutual TLS 1.3 ExportKeyingMaterial channel binding (ClientProof & ServerProof)
//   - AEAD & Port-Hopping subkey derivation
type Authenticator struct {
	kMask        []byte
	kToken       []byte
	kClientProof []byte
	kServerProof []byte
	kQUICC2S     []byte
	kQUICS2C     []byte
	kPortHop     []byte

	mu         sync.Mutex
	seenNonces map[[16]byte]int64
	stopCh     chan struct{}
}

func NewAuthenticator(psk []byte) *Authenticator {
	a := &Authenticator{
		kMask:        DeriveSubkey(psk, "token-ts-mask"),
		kToken:       DeriveSubkey(psk, "token-mac"),
		kClientProof: DeriveSubkey(psk, "ekm-client-proof"),
		kServerProof: DeriveSubkey(psk, "ekm-server-proof"),
		kQUICC2S:     DeriveSubkey(psk, "quic-aes128-gcm-c2s")[:16],
		kQUICS2C:     DeriveSubkey(psk, "quic-aes128-gcm-s2c")[:16],
		kPortHop:     DeriveSubkey(psk, "udp-port-hop"),
		seenNonces:   make(map[[16]byte]int64),
		stopCh:       make(chan struct{}),
	}
	go a.cleanupLoop()
	return a
}

func (a *Authenticator) QUICAEADKeys() (c2s, s2c []byte) {
	return append([]byte(nil), a.kQUICC2S...), append([]byte(nil), a.kQUICS2C...)
}
func (a *Authenticator) PortHopKey() []byte  { return append([]byte(nil), a.kPortHop...) }

func (a *Authenticator) tsMask(nonce []byte) [4]byte {
	m := hmac.New(sha256.New, a.kMask)
	m.Write(nonce)
	sum := m.Sum(nil)
	var out [4]byte
	copy(out[:], sum[:4])
	return out
}

func (a *Authenticator) GenerateSessionID() ([TokenSize]byte, error) {
	var token [TokenSize]byte
	if _, err := rand.Read(token[0:16]); err != nil {
		return token, err
	}

	var tsBytes [4]byte
	binary.BigEndian.PutUint32(tsBytes[:], uint32(time.Now().Unix()))
	mask := a.tsMask(token[0:16])
	for i := 0; i < 4; i++ {
		token[16+i] = tsBytes[i] ^ mask[i]
	}

	mac := hmac.New(sha256.New, a.kToken)
	mac.Write(token[0:20])
	copy(token[20:32], mac.Sum(nil)[:12])
	return token, nil
}

func (a *Authenticator) VerifySessionID(sessionID []byte) error {
	if len(sessionID) != TokenSize {
		return ErrInvalidFormat
	}

	mac := hmac.New(sha256.New, a.kToken)
	mac.Write(sessionID[0:20])
	expected := mac.Sum(nil)[:12]
	if !hmac.Equal(sessionID[20:32], expected) {
		return ErrInvalidHMAC
	}

	mask := a.tsMask(sessionID[0:16])
	var tsBytes [4]byte
	for i := 0; i < 4; i++ {
		tsBytes[i] = sessionID[16+i] ^ mask[i]
	}
	ts := int64(binary.BigEndian.Uint32(tsBytes[:]))
	now := time.Now().Unix()
	if math.Abs(float64(now-ts)) > MaxClockSkew {
		return ErrExpiredToken
	}

	var nonce [16]byte
	copy(nonce[:], sessionID[0:16])

	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.seenNonces[nonce]; exists {
		return ErrReplayAttack
	}
	if len(a.seenNonces) >= maxReplayEntries {
		for k, exp := range a.seenNonces {
			if now > exp {
				delete(a.seenNonces, k)
			}
		}
		if len(a.seenNonces) >= maxReplayEntries {
			return ErrReplayAttack
		}
	}
	a.seenNonces[nonce] = now + (MaxClockSkew * 2)
	return nil
}

func (a *Authenticator) cleanupLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now().Unix()
			a.mu.Lock()
			for k, exp := range a.seenNonces {
				if now > exp {
					delete(a.seenNonces, k)
				}
			}
			a.mu.Unlock()
		case <-a.stopCh:
			return
		}
	}
}

func (a *Authenticator) Close() {
	select {
	case <-a.stopCh:
	default:
		close(a.stopCh)
	}
}

func (a *Authenticator) ComponentName() string { return "stealth_replay_cache" }

func (a *Authenticator) ResetToDefault() error {
	a.mu.Lock()
	clear(a.seenNonces)
	a.mu.Unlock()
	return nil
}
