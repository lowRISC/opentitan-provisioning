// Copyright lowRISC contributors (OpenTitan project).
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

package se

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bazelbuild/rules_go/go/tools/bazel"
	"github.com/miekg/pkcs11"
	"golang.org/x/crypto/sha3"

	"github.com/lowRISC/opentitan-provisioning/src/pk11"
	ts "github.com/lowRISC/opentitan-provisioning/src/pk11/test_support"
	"github.com/lowRISC/opentitan-provisioning/src/utils"
)

const (
	diceTBSPath      = "src/spm/services/testdata/tbs.der"
	diceMLDSATBSPath = "src/spm/services/testdata/mldsa_tbs.der"
	diceCAKeyPath    = "src/spm/services/testdata/sk.pkcs8.der"
	diceCACertPath   = "src/spm/services/testdata/dice_ca.pem"
)

// readFile reads a file from the runfiles directory.
func readFile(t *testing.T, filename string) []byte {
	t.Helper()
	filename, err := bazel.Runfile(filename)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatalf("unable to load file: %q, error: %v", filename, err)
	}
	return data
}

// Creates a new HSM for a test by reaching into the tests's SoftHSM token.
func MakeHSM(t *testing.T) (*HSM, []byte, []byte) {
	t.Helper()
	s := ts.GetSession(t)
	ts.Check(t, s.Login(pk11.NormalUser, ts.UserPin))

	// Initialize HSM with KHsks.
	hs := sha256.Sum256([]byte("high security seed"))
	hsSeed := hs[:]
	hsks, err := s.ImportGenericSecret(hsSeed, &pk11.KeyOptions{Extractable: false})
	ts.Check(t, err)
	hsksUID, err := hsks.UID()
	ts.Check(t, err)

	// Initialize HSM with KLsks.
	ls := sha256.Sum256([]byte("low security seed"))
	lsSeed := ls[:]
	lsks, err := s.ImportGenericSecret(lsSeed, &pk11.KeyOptions{Extractable: false})
	ts.Check(t, err)
	lsksUID, err := lsks.UID()
	ts.Check(t, err)

	// Initialize HSM with TokenWrappingKey.
	twrap, err := s.GenerateRSA(3072, 0x010001, &pk11.KeyOptions{
		Extractable: true,
		Token:       true,
		Wrapping:    true,
		Encryption:  true,
	})
	ts.Check(t, err)

	err = twrap.PrivateKey.SetLabel("TokenWrappingKey")
	ts.Check(t, err)
	twpPrivUID, err := twrap.PrivateKey.UID()
	ts.Check(t, err)

	err = twrap.PublicKey.SetLabel("TokenWrappingKey")
	ts.Check(t, err)
	twpPubUID, err := twrap.PublicKey.UID()
	ts.Check(t, err)

	// Initialize session queue.
	numSessions := 1
	sessions := newSessionQueue(numSessions)
	err = sessions.insert(s)
	ts.Check(t, err)

	return &HSM{
			SymmetricKeys: map[string][]byte{
				"HighSecKdfSeed": hsksUID,
				"LowSecKdfSeed":  lsksUID,
			},
			PublicKeys: map[string][]byte{
				"TokenWrappingKey": twpPubUID,
			},
			PrivateKeys: map[string][]byte{
				"TokenWrappingKey": twpPrivUID,
			},
			sessions: sessions,
		},
		hsSeed,
		lsSeed
}

// PKCS#11 session states, which the pkcs11 package does not define.
const (
	ckSessionRWPublic = 2
	ckSessionRWUser   = 3
)

// loginState returns the state of a new session on the test's token. All
// sessions on a token share the login, which ends when the last one is closed.
func loginState(t *testing.T) uint {
	t.Helper()
	ctx := ts.GetMod().Raw()
	slots, err := ctx.GetSlotList(true)
	ts.Check(t, err)
	sh, err := ctx.OpenSession(slots[ts.GetSlot(t)], pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	ts.Check(t, err)
	defer ctx.CloseSession(sh)
	info, err := ctx.GetSessionInfo(sh)
	ts.Check(t, err)
	return info.State
}

func TestNewHSMFailureClosesSessions(t *testing.T) {
	ts.GetMod()
	working := HSMConfig{
		SOPath:      ts.Plugin(),
		SlotID:      ts.GetSlot(t),
		HSMPassword: ts.UserPin,
		NumSessions: 3,
	}
	broken := working
	broken.PrivateKeys = []string{"missing-label"}

	if _, err := NewHSM(broken); err == nil {
		t.Fatal("NewHSM succeeded with a missing private key label")
	}
	if got := loginState(t); got != ckSessionRWPublic {
		t.Errorf("session state after a failed load = %d, want public: sessions were left open", got)
	}

	_, err := NewHSM(working)
	ts.Check(t, err)
	if _, err := NewHSM(broken); err == nil {
		t.Fatal("NewHSM succeeded with a missing private key label")
	}
	if got := loginState(t); got != ckSessionRWUser {
		t.Errorf("session state = %d, want logged in: a failed load logged out a working HSM", got)
	}
}

func TestGenerateTokens(t *testing.T) {
	hsm, hsSeed, lsSeed := MakeHSM(t)

	// test unlock token
	testUnlockTokenParams := TokenParams{
		SeedLabel:   "LowSecKdfSeed",
		Type:        TokenTypeSecurityLo,
		Op:          TokenOpRaw,
		SizeInBits:  128,
		Sku:         "test sku",
		Diversifier: []byte("test_unlock"),
		Wrap:        WrappingMechanismNone,
	}
	// test exit token
	testExitTokenParams := TokenParams{
		SeedLabel:   "LowSecKdfSeed",
		Type:        TokenTypeSecurityLo,
		Op:          TokenOpRaw,
		SizeInBits:  128,
		Sku:         "test sku",
		Diversifier: []byte("test_exit"),
		Wrap:        WrappingMechanismNone,
	}
	// wafer authentication token
	wasParams := TokenParams{
		SeedLabel:   "HighSecKdfSeed",
		Type:        TokenTypeSecurityHi,
		Op:          TokenOpRaw,
		SizeInBits:  256,
		Sku:         "test sku",
		Diversifier: []byte("was"),
		Wrap:        WrappingMechanismNone,
	}
	params := []*TokenParams{
		&testUnlockTokenParams,
		&testExitTokenParams,
		&wasParams,
	}

	// Generate the actual tokens (using the HSM).
	res, err := hsm.GenerateTokens(context.Background(), params)
	ts.Check(t, err)
	tokens := make([][]byte, len(res))
	for i, r := range res {
		tokens[i] = r.Token
	}

	// Check actual tokens match those generated using the go crypto package.
	for i, p := range params {
		// Generate expected token.
		var seed []byte
		if p.Type == TokenTypeSecurityHi {
			seed = hsSeed
		} else {
			seed = lsSeed
		}
		h2 := hmac.New(sha256.New, seed)
		h2.Write(p.Diversifier)
		expected_token := h2.Sum(nil)[:p.SizeInBits/8]

		if p.Op == TokenOpHashedOtLcToken {
			hasher := sha3.NewCShake128([]byte(""), []byte("LC_CTRL"))
			hasher.Write(expected_token)
			hasher.Read(expected_token)
		}

		// Check the actual and expected tokens are equal.
		log.Printf("Actual   Token: %q", hex.EncodeToString(tokens[i]))
		log.Printf("Expected Token: %q", hex.EncodeToString(expected_token))
		if !bytes.Equal(tokens[i], expected_token) {
			t.Fatal("token generation failed")
		}
	}
}

func TestGenerateSymmKeysWrap(t *testing.T) {
	hsm, _, _ := MakeHSM(t)

	// RMA token
	rmaParams := TokenParams{
		Type:         TokenTypeKeyGen,
		Op:           TokenOpHashedOtLcToken,
		SizeInBits:   128,
		Sku:          "test sku",
		Diversifier:  []byte("rma: device_id"),
		Wrap:         WrappingMechanismRSAPCKS,
		WrapKeyLabel: "TokenWrappingKey",
	}
	params := []*TokenParams{
		&rmaParams,
	}

	// Generate the actual tokens (using the HSM).
	res, err := hsm.GenerateTokens(context.Background(), params)
	ts.Check(t, err)
	if len(res) != 1 {
		t.Fatal("expected 1 token, got", len(res))
	}
	r := res[0]

	// Unwrap the token using the HSM and check that the unwrapped token matches
	// the expected one.
	expected_token := func() []byte {
		s, release := hsm.sessions.getHandle()
		defer release()

		wk, _ := hsm.PrivateKeys["TokenWrappingKey"]
		pk, err := s.FindPrivateKey(wk)
		ts.Check(t, err)

		seed, err := s.UnwrapGenSecret(r.WrappedKey, pk, pk11.GenSecretWrapMechanismRsaPcks, &pk11.KeyOptions{Extractable: true})
		ts.Check(t, err)

		tBytes, err := seed.SignHMAC256(rmaParams.Diversifier)
		ts.Check(t, err)
		tBytes = tBytes[:rmaParams.SizeInBits/8]

		hasher := sha3.NewCShake128([]byte(""), []byte("LC_CTRL"))
		hasher.Write(tBytes)
		hasher.Read(tBytes)
		return tBytes
	}()

	log.Printf("Actual   Token: %q", hex.EncodeToString(r.Token))
	log.Printf("Expected Token: %q", hex.EncodeToString(expected_token))
	if !bytes.Equal(r.Token, expected_token) {
		t.Fatal("generate token failed")
	}
}

// MintECDSAKeys generates a P256 ECDSA key pair to be used by various tests
// below as the keys to a Certificate Authority (CA) or HSM identity.
// It requires an initialized `hsm` instance.
func MintECDSAKeys(t *testing.T, hsm *HSM) (pk11.KeyPair, error) {
	session, release := hsm.sessions.getHandle()
	defer release()
	return session.GenerateECDSA(elliptic.P256(), &pk11.KeyOptions{Extractable: true})
}

func TestEndorseCert(t *testing.T) {
	log.Printf("TestEndorseCert")
	hsm, _, _ := MakeHSM(t)

	const kcaPrivName = "kca_priv"

	// The following nested function is required to avoid deadlocks when calling
	// `hsm.sessions.getHandle()` in the `EndorseCert` function.
	importCAKey := func() {
		privateKeyDer := readFile(t, diceCAKeyPath)
		privateKey, err := x509.ParsePKCS8PrivateKey(privateKeyDer)
		ts.Check(t, err)

		// Import the CA key into the HSM.
		session, release := hsm.sessions.getHandle()
		defer release()

		// Cast the private key to an ECDSA private key to make sure the
		// `ImportKey` function imports the key as an ECDSA key.
		privateKey = privateKey.(*ecdsa.PrivateKey)
		ca, err := session.ImportKey(privateKey, &pk11.KeyOptions{
			Extractable: true,
			Token:       true,
		})
		ts.Check(t, err)
		err = ca.SetLabel(kcaPrivName)
		ts.Check(t, err)
	}

	importCAKey()
	caCertPEM := readFile(t, diceCACertPath)
	caCertBlock, _ := pem.Decode(caCertPEM)
	caCert, err := x509.ParseCertificate(caCertBlock.Bytes)
	ts.Check(t, err)

	log.Printf("Reading TBS")
	tbs := readFile(t, diceTBSPath)

	log.Printf("Endorsing cert")
	sigAlg := x509.ECDSAWithSHA256
	certDER, err := hsm.EndorseCert(context.Background(), tbs, EndorseCertParams{
		KeyLabel:           kcaPrivName,
		SignatureAlgorithm: &sigAlg,
		Roots:              []*x509.Certificate{caCert},
		Intermediates:      []*x509.Certificate{},
	})
	ts.Check(t, err)

	_, err = x509.ParseCertificate(certDER)
	ts.Check(t, err)
}

func TestEndorseData(t *testing.T) {
	log.Printf("TestEndorseData")
	hsm, _, _ := MakeHSM(t)

	// Mint ECDSA keys on HSM.
	identityKeyPair, err := MintECDSAKeys(t, hsm)
	ts.Check(t, err)

	_, release := hsm.sessions.getHandle()
	// Add labels to key objects in the HSM.
	const kIdPrivName = "kid_priv"
	const kIdPubName = "kid_pub"
	err = identityKeyPair.PrivateKey.SetLabel(kIdPrivName)
	ts.Check(t, err)
	err = identityKeyPair.PublicKey.SetLabel(kIdPubName)
	ts.Check(t, err)
	// Export public key from HSM.
	idPublicKeyExported, err := identityKeyPair.PublicKey.ExportKey()
	ts.Check(t, err)
	idPublicKey := idPublicKeyExported.(*ecdsa.PublicKey)
	release()

	log.Printf("Reading data")
	data := readFile(t, diceTBSPath)

	// Perform data signature operation.
	log.Printf("Endorsing data")
	sigAlg := x509.ECDSAWithSHA256
	asn1PubKey, asn1Sig, err := hsm.EndorseData(context.Background(), data, EndorseCertParams{
		KeyLabel:           kIdPrivName,
		SignatureAlgorithm: &sigAlg,
	})
	ts.Check(t, err)

	// Check public key.
	pub, err := x509.ParsePKIXPublicKey(asn1PubKey)
	ts.Check(t, err)
	pubKey := pub.(*ecdsa.PublicKey)
	if pubKey.X.Cmp(idPublicKey.X) != 0 {
		t.Fatal("pubkey (X) exported does not match one in HSM")
	}
	if pubKey.Y.Cmp(idPublicKey.Y) != 0 {
		t.Fatal("pubkey (Y) exported does not match one in HSM")
	}
	// Verify signatures.
	log.Printf("Verifying data signature")
	dataHash := sha256.Sum256(data)
	var sig struct{ R, S *big.Int }
	_, err = asn1.Unmarshal(asn1Sig, &sig)
	verfied := ecdsa.Verify(idPublicKey, dataHash[:], sig.R, sig.S)
	if !verfied {
		t.Errorf("signature failed to verify")
	}
}

func TestVerifyWASSignature(t *testing.T) {
	hsm, hsSeed, _ := MakeHSM(t)

	data, err := utils.GenerateRandom(4096)
	ts.Check(t, err)

	devID, err := utils.GenerateRandom(16)
	ts.Check(t, err)

	dev := append([]byte("was"), devID...)

	mac := hmac.New(sha256.New, hsSeed)
	mac.Write(dev)
	was := mac.Sum(nil)

	// The WAS key is loaded into the HMAC peripheral on the device as an array
	// of 32-bit words. On a little-endian system, this causes the bytes within
	// each word to be swapped. We must perform the same transformation on the
	// key before using it in Go's HMAC implementation.
	for i := 0; i < len(was); i += 4 {
		was[i], was[i+1], was[i+2], was[i+3] = was[i+3], was[i+2], was[i+1], was[i]
	}

	mac = hmac.New(sha256.New, was)
	mac.Write(data)
	sig := mac.Sum(nil)

	err = hsm.VerifyWASSignature(context.Background(), VerifyWASParams{
		Data:        data,
		Diversifier: dev,
		Sku:         "sival",
		Seed:        "HighSecKdfSeed",
		Signature:   sig,
	})
	ts.Check(t, err)
}

func TestVerifyWASSignatureLogOnly(t *testing.T) {
	hsm, hsSeed, _ := MakeHSM(t)

	data, err := utils.GenerateRandom(4096)
	ts.Check(t, err)

	devID, err := utils.GenerateRandom(16)
	ts.Check(t, err)

	dev := append([]byte("was"), devID...)

	mac := hmac.New(sha256.New, hsSeed)
	mac.Write(dev)
	was := mac.Sum(nil)

	mac = hmac.New(sha256.New, was)
	mac.Write(data)
	sig := mac.Sum(nil)
	// Make the signature incorrect.
	sig[0] ^= 0xff

	t.Run("incorrect signature log only", func(t *testing.T) {
		err = hsm.VerifyWASSignature(context.Background(), VerifyWASParams{
			Data:        data,
			Diversifier: dev,
			Sku:         "sival",
			Seed:        "HighSecKdfSeed",
			Signature:   sig,
			LogOnly:     true,
		})
		if err != nil {
			t.Errorf("VerifyWASSignature() with LogOnly failed: %v", err)
		}
	})

	t.Run("incorrect signature no log only", func(t *testing.T) {
		err = hsm.VerifyWASSignature(context.Background(), VerifyWASParams{
			Data:        data,
			Diversifier: dev,
			Sku:         "sival",
			Seed:        "HighSecKdfSeed",
			Signature:   sig,
			LogOnly:     false,
		})
		if err == nil {
			t.Errorf("VerifyWASSignature() with incorrect signature and no LogOnly should have failed")
		}
	})
}

func TestEndorseCertMldsa(t *testing.T) {
	hsm, _, _ := MakeHSM(t)

	const kcaPrivName = "kca_priv"

	// Generate MLDSA key on HSM
	genMldsaKey := func() {
		session, release := hsm.sessions.getHandle()
		defer release()

		kp, err := session.GenerateMLDSA(pk11.MldsaParameterSet44, &pk11.KeyOptions{
			Extractable: true,
			Token:       true,
		})
		ts.Check(t, err)
		err = kp.PrivateKey.SetLabel(kcaPrivName)
		ts.Check(t, err)
	}

	genMldsaKey()

	tbs := readFile(t, diceMLDSATBSPath)

	_, err := hsm.EndorseCert(context.Background(), tbs, EndorseCertParams{
		KeyLabel:       kcaPrivName,
		MldsaAlgorithm: &MldsaParams{ParameterSets: MldsaParameterSet44},
		Roots:          []*x509.Certificate{},
		Intermediates:  []*x509.Certificate{},
	})

	ts.Check(t, err)
}

func TestEndorseDataMldsa(t *testing.T) {
	hsm, _, _ := MakeHSM(t)

	// Generate ML-DSA-87 keys on HSM.
	session, release := hsm.sessions.getHandle()
	identityKeyPair, err := session.GenerateMLDSA(pk11.MldsaParameterSet87, &pk11.KeyOptions{
		Extractable: true,
		Token:       true,
	})
	ts.Check(t, err)

	// Add labels to key objects in the HSM.
	const kIdPrivName = "kid_priv"
	const kIdPubName = "kid_pub"
	err = identityKeyPair.PrivateKey.SetLabel(kIdPrivName)
	ts.Check(t, err)
	err = identityKeyPair.PublicKey.SetLabel(kIdPubName)
	ts.Check(t, err)
	release()

	data := readFile(t, diceTBSPath)

	asn1PubKey, sigBytes, err := hsm.EndorseData(context.Background(), data, EndorseCertParams{
		KeyLabel:       kIdPrivName,
		MldsaAlgorithm: &MldsaParams{ParameterSets: MldsaParameterSet87},
	})
	ts.Check(t, err)

	if len(asn1PubKey) == 0 {
		t.Fatal("expected non-empty ASN.1 DER MLDSA public key")
	}
	if len(sigBytes) == 0 {
		t.Fatal("expected non-empty MLDSA signature")
	}

	pub, err := ParseMLDSA87PublicKeySPKI(asn1PubKey)
	ts.Check(t, err)
	if err := mldsa.Verify(pub, data, sigBytes, nil); err != nil {
		t.Fatalf("failed to verify MLDSA signature: %v", err)
	}

	// Non-87 parameter sets are rejected for EndorseData.
	_, _, err = hsm.EndorseData(context.Background(), data, EndorseCertParams{
		KeyLabel:       kIdPrivName,
		MldsaAlgorithm: &MldsaParams{ParameterSets: MldsaParameterSet44},
	})
	if err == nil {
		t.Fatal("expected error for non-ML-DSA-87 parameter set, got nil")
	}
}

func TestEndorseCertNoAlg(t *testing.T) {
	hsm, _, _ := MakeHSM(t)

	const kcaPrivName = "kca_priv"

	// Import a dummy key so the key lookup succeeds
	importCAKey := func() {
		privateKeyDer := readFile(t, diceCAKeyPath)
		privateKey, err := x509.ParsePKCS8PrivateKey(privateKeyDer)
		ts.Check(t, err)

		session, release := hsm.sessions.getHandle()
		defer release()

		privateKey = privateKey.(*ecdsa.PrivateKey)
		ca, err := session.ImportKey(privateKey, &pk11.KeyOptions{
			Extractable: true,
			Token:       true,
		})
		ts.Check(t, err)
		err = ca.SetLabel(kcaPrivName)
		ts.Check(t, err)
	}

	importCAKey()

	tbs := readFile(t, diceTBSPath)

	_, err := hsm.EndorseCert(context.Background(), tbs, EndorseCertParams{
		KeyLabel:      kcaPrivName,
		Roots:         []*x509.Certificate{},
		Intermediates: []*x509.Certificate{},
	})

	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "no signature algorithm specified") {
		t.Fatalf("expected error containing 'no signature algorithm specified', got %v", err)
	}
}

func TestEndorseDataNoAlg(t *testing.T) {
	hsm, _, _ := MakeHSM(t)

	// Mint ECDSA keys on HSM.
	identityKeyPair, err := MintECDSAKeys(t, hsm)
	ts.Check(t, err)

	_, release := hsm.sessions.getHandle()
	// Add labels to key objects in the HSM.
	const kIdPrivName = "kid_priv"
	const kIdPubName = "kid_pub"
	err = identityKeyPair.PrivateKey.SetLabel(kIdPrivName)
	ts.Check(t, err)
	err = identityKeyPair.PublicKey.SetLabel(kIdPubName)
	ts.Check(t, err)
	release()

	data := readFile(t, diceTBSPath)

	_, _, err = hsm.EndorseData(context.Background(), data, EndorseCertParams{
		KeyLabel: kIdPrivName,
	})

	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "no signature algorithm specified") {
		t.Fatalf("expected error containing 'no signature algorithm specified', got %v", err)
	}
}

// A request must not wait for a session once it has ended, nor take one.
func TestRequestEndStopsSessionWait(t *testing.T) {
	hsm, _, _ := MakeHSM(t)
	_, release := hsm.sessions.getHandle()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := hsm.GenerateTokens(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("GenerateTokens with all sessions busy = %v, want deadline exceeded", err)
	}
	release()

	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := hsm.GenerateTokens(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("GenerateTokens for a canceled request = %v, want canceled", err)
	}
	if got := len(hsm.sessions.s); got != 1 {
		t.Errorf("free sessions = %d, want 1", got)
	}
}
