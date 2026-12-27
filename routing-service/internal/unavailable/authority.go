// SPDX-FileCopyrightText: 2026 José Henrique
// SPDX-License-Identifier: GPL-3.0-or-later

package unavailable

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jhenrique09/tunnelboard/routing-service/internal/state"
)

const (
	authorityCertificateFile = "authority.pem"
	authorityKeyFile         = "authority-key.pem"
	authorityLifetime        = 10 * 365 * 24 * time.Hour
	leafLifetime             = 24 * time.Hour
	leafRenewBefore          = time.Hour
	maxCachedLeaves          = 256
)

// Authority is the per-installation certificate authority of the page. Its key
// never leaves the protected service directory; only the certificate is returned
// to the application, which trusts it for SSL in the user's own store, and to the
// Linux installer, which adds it to the system's store.
type Authority struct {
	directory string
	now       func() time.Time

	mutex       sync.Mutex
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	pem         []byte
	leaves      map[string]*tls.Certificate
	// checked records that the files were read and held no usable authority;
	// loadError is what that read found. Both stay until create or remove, so a
	// missing authority is not looked up on disk on every status or tick.
	checked   bool
	loadError error
	reads     int
}

func NewAuthority(directory string, now func() time.Time) *Authority {
	if now == nil {
		now = time.Now
	}
	return &Authority{directory: directory, now: now, leaves: map[string]*tls.Certificate{}}
}

// Certificate returns the authority certificate in PEM form, creating the
// authority first when create is set. It returns nil when none exists.
func (authority *Authority) Certificate(create bool) ([]byte, error) {
	authority.mutex.Lock()
	defer authority.mutex.Unlock()
	if err := authority.loadLocked(); err != nil {
		if !create {
			return nil, err
		}
		// An incomplete or corrupt authority, for example after a crash while it
		// was written, is kept aside for inspection and replaced.
		if asideErr := authority.setAsideLocked(); asideErr != nil {
			return nil, errors.Join(err, asideErr)
		}
	}
	if authority.certificate == nil && create {
		if err := authority.createLocked(); err != nil {
			return nil, err
		}
	}
	if authority.certificate == nil {
		return nil, nil
	}
	return append([]byte(nil), authority.pem...), nil
}

// Remove deletes the authority and every issued certificate. It never reads the
// files first, so a damaged authority can always be removed.
func (authority *Authority) Remove() error {
	authority.mutex.Lock()
	defer authority.mutex.Unlock()
	authority.certificate, authority.key, authority.pem = nil, nil, nil
	authority.leaves = map[string]*tls.Certificate{}
	authority.checked, authority.loadError = false, nil
	var result error
	for _, name := range []string{authorityKeyFile, authorityCertificateFile} {
		if err := os.Remove(filepath.Join(authority.directory, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

// setAsideLocked renames an unusable authority directory out of the way. The
// renamed copy stays in the same protected parent directory.
func (authority *Authority) setAsideLocked() error {
	aside := fmt.Sprintf("%s.invalid-%d", authority.directory, authority.now().UnixNano())
	if err := os.Rename(authority.directory, aside); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("set the unusable unavailable-page authority aside: %w", err)
	}
	authority.checked, authority.loadError = false, nil
	return nil
}

// Available reports whether an authority exists without creating one.
func (authority *Authority) Available() bool {
	authority.mutex.Lock()
	defer authority.mutex.Unlock()
	return authority.loadLocked() == nil && authority.certificate != nil
}

func (authority *Authority) loadLocked() error {
	if authority.certificate != nil {
		return nil
	}
	if authority.checked {
		return authority.loadError
	}
	authority.loadError = authority.readLocked()
	authority.checked = authority.certificate == nil
	return authority.loadError
}

func (authority *Authority) readLocked() error {
	authority.reads++
	certificatePEM, certificateError := os.ReadFile(filepath.Join(authority.directory, authorityCertificateFile))
	keyPEM, keyError := os.ReadFile(filepath.Join(authority.directory, authorityKeyFile))
	if errors.Is(certificateError, os.ErrNotExist) && errors.Is(keyError, os.ErrNotExist) {
		return nil
	}
	if certificateError != nil || keyError != nil {
		return errors.New("the unavailable-page authority is incomplete")
	}
	// A file anyone but the service could have planted is never used: on
	// Windows a standard user could create this directory before the service.
	for _, name := range []string{authorityCertificateFile, authorityKeyFile} {
		if err := state.RequireTrustedOwner(filepath.Join(authority.directory, name)); err != nil {
			return fmt.Errorf("the unavailable-page authority is not trusted: %w", err)
		}
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certificateBlock == nil || keyBlock == nil || certificateBlock.Type != "CERTIFICATE" || keyBlock.Type != "PRIVATE KEY" {
		return errors.New("the unavailable-page authority is invalid")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil || !certificate.IsCA {
		return errors.New("the unavailable-page authority is invalid")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || !key.PublicKey.Equal(certificate.PublicKey) {
		return errors.New("the unavailable-page authority key does not match its certificate")
	}
	authority.certificate, authority.key, authority.pem = certificate, key, certificatePEM
	return nil
}

func (authority *Authority) createLocked() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	identifier := make([]byte, 6)
	if _, err := rand.Read(identifier); err != nil {
		return err
	}
	now := authority.now()
	template := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject: pkix.Name{
			CommonName:         "TunnelBoard Local Unavailable Page",
			Organization:       []string{"TunnelBoard"},
			OrganizationalUnit: []string{"Installation " + hex.EncodeToString(identifier)},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(authorityLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := authority.installLocked(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), certificatePEM); err != nil {
		return err
	}
	authority.certificate, authority.key, authority.pem = certificate, key, certificatePEM
	authority.leaves = map[string]*tls.Certificate{}
	authority.checked, authority.loadError = false, nil
	return nil
}

// installLocked writes the key and the certificate into a new private
// directory and renames it into place, so a crash leaves either the previous
// authority, no authority, or the complete new one, never a key without its
// certificate.
func (authority *Authority) installLocked(keyPEM, certificatePEM []byte) error {
	parent := filepath.Dir(authority.directory)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(parent, "."+filepath.Base(authority.directory)+"-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := state.ProtectDirectory(staging, state.ServiceOnly); err != nil {
		return err
	}
	if err := state.AtomicWrite(filepath.Join(staging, authorityKeyFile), keyPEM, 0o600); err != nil {
		return err
	}
	if err := state.AtomicWrite(filepath.Join(staging, authorityCertificateFile), certificatePEM, 0o644); err != nil {
		return err
	}
	previous := ""
	if _, err := os.Lstat(authority.directory); err == nil {
		previous = fmt.Sprintf("%s.previous-%d", authority.directory, authority.now().UnixNano())
		if err := os.Rename(authority.directory, previous); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(staging, authority.directory); err != nil {
		if previous != "" {
			_ = os.Rename(previous, authority.directory)
		}
		return err
	}
	if previous != "" {
		_ = os.RemoveAll(previous)
	}
	return nil
}

// Leaf issues, or returns from memory, a short-lived server certificate for one
// host name or one address. The caller decides whether the name is routed by
// the parked connection; this function never sees a name it was not given.
func (authority *Authority) Leaf(name string, address netip.Addr) (*tls.Certificate, error) {
	authority.mutex.Lock()
	defer authority.mutex.Unlock()
	if err := authority.loadLocked(); err != nil {
		return nil, err
	}
	if authority.certificate == nil {
		return nil, errors.New("no unavailable-page authority is installed")
	}
	key := "dns:" + name
	if name == "" {
		if !address.IsValid() {
			return nil, errors.New("a certificate needs a name or an address")
		}
		key = "ip:" + address.String()
	}
	now := authority.now()
	if cached := authority.leaves[key]; cached != nil && cached.Leaf != nil && now.Before(cached.Leaf.NotAfter.Add(-leafRenewBefore)) {
		return cached, nil
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: randomSerial(),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(leafLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if name != "" {
		template.Subject = pkix.Name{CommonName: name}
		template.DNSNames = []string{name}
	} else {
		template.Subject = pkix.Name{CommonName: address.String()}
		template.IPAddresses = []net.IP{net.IP(address.Unmap().AsSlice())}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority.certificate, &leafKey.PublicKey, authority.key)
	if err != nil {
		return nil, fmt.Errorf("issue unavailable-page certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	issued := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey, Leaf: leaf}
	if len(authority.leaves) >= maxCachedLeaves {
		authority.leaves = map[string]*tls.Certificate{}
	}
	authority.leaves[key] = issued
	return issued, nil
}

// ProbeName is the one name issued outside a parked connection, and only through
// the protected service channel, never by the listener. It is reserved by RFC 6761,
// so the probe can never be presented by a real destination; the application
// verifies it with the operating system to learn whether the authority is trusted.
const ProbeName = "trust-check.tunnelboard.invalid"

// Probe returns the PEM of a leaf issued for ProbeName.
func (authority *Authority) Probe() ([]byte, error) {
	leaf, err := authority.Leaf(ProbeName, netip.Addr{})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]}), nil
}

func randomSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		panic(err)
	}
	return serial.Add(serial, big.NewInt(1))
}
