// Copyright lowRISC contributors (OpenTitan project).
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

// Package spm implements the gRPC Spm server interface.
package spm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/lowRISC/opentitan-provisioning/src/ate"
	"github.com/lowRISC/opentitan-provisioning/src/proto/validators"
	"github.com/lowRISC/opentitan-provisioning/src/spm/services/se"
	"github.com/lowRISC/opentitan-provisioning/src/spm/services/skucfg"
	"github.com/lowRISC/opentitan-provisioning/src/spm/services/skumgr"
	"github.com/lowRISC/opentitan-provisioning/src/transport/auth_service/session_token"
	"github.com/lowRISC/opentitan-provisioning/src/utils"

	pbp "github.com/lowRISC/opentitan-provisioning/src/pa/proto/pa_go_pb"
	pbc "github.com/lowRISC/opentitan-provisioning/src/proto/crypto/cert_go_pb"
	pbcommon "github.com/lowRISC/opentitan-provisioning/src/proto/crypto/common_go_pb"
	pbm "github.com/lowRISC/opentitan-provisioning/src/proto/crypto/mldsa_go_pb"
	pbs "github.com/lowRISC/opentitan-provisioning/src/spm/proto/spm_go_pb"
)

// Options contain configuration options for the SPM service.
type Options struct {
	// HSMSOLibPath contains the path to the PCKS#11 interface used to connect
	// to the HSM.
	HSMSOLibPath string

	// SPMAuthConfigFile contains the path to the SPM authentication
	// configuration file.
	SPMAuthConfigFile string

	// SPMConfigDir contains the path to the SPM configuration directory. All
	// configuration files must be relative to this path.
	SPMConfigDir string

	// File contains the full file path of the HSM's password
	HsmPWFile string
}

// server is the server object.
type server struct {
	// configDir points to the directory holding all SKU configuration files
	// and assets.
	configDir string

	// hsmSOLibPath points to the HSM dynamic library file path.
	hsmSOLibPath string

	// hsmPasswordFile holds the full file path of the HSM's password
	hsmPasswordFile string

	// authCfg contains the configuration of the authentication token
	authCfg *skucfg.Auth

	// skuManager manages SKU configurations and assets.
	skuManager *skumgr.Manager
}

const (
	SubjectKeySize int  = 10
	TokenSize      int  = 16
	BigEndian      bool = true
	LittleEndian   bool = false
)

func generateSessionToken(n int) (string, error) {
	token, err := session_token.GetInstance()
	if err != nil {
		return "", err
	}
	return token.Generate(n)
}

// NewSpmServer returns an implementation of the SPM gRPC server.
func NewSpmServer(opts Options) (pbs.SpmServiceServer, error) {
	if _, err := os.Stat(opts.SPMConfigDir); os.IsNotExist(err) {
		return nil, fmt.Errorf("config directory does not exist: %q, error: %v", opts.SPMConfigDir, err)
	}

	var config skucfg.Auth
	err := utils.LoadConfig(opts.SPMConfigDir, opts.SPMAuthConfigFile, &config)
	if err != nil {
		return nil, fmt.Errorf("could not load sku auth config file %q: %v", opts.SPMAuthConfigFile, err)
	}

	session_token.NewSessionTokenInstance()

	skuManager := skumgr.NewManager(skumgr.Options{
		ConfigDir:       opts.SPMConfigDir,
		HSMSOLibPath:    opts.HSMSOLibPath,
		HsmPasswordFile: opts.HsmPWFile,
	})

	return &server{
		configDir:       opts.SPMConfigDir,
		hsmSOLibPath:    opts.HSMSOLibPath,
		hsmPasswordFile: opts.HsmPWFile,
		authCfg: &skucfg.Auth{
			SkuAuthCfgList: config.SkuAuthCfgList,
		},
		skuManager: skuManager,
	}, nil
}

func (s *server) initSku(sku string) (string, error) {
	token, err := generateSessionToken(TokenSize)
	if err != nil {
		return "", fmt.Errorf("failed to generate session token: %v", err)
	}
	_, err = s.skuManager.LoadSku(sku)
	if err != nil {
		return "", fmt.Errorf("failed to initialize sku %q: %v", sku, err)
	}
	return token, nil
}

// findSkuAuth returns an empty sku auth config, if nor sku or a family sku can be found
// in the map config, otherwise the relavent sku auth config will be return.
func (s *server) findSkuAuth(sku string) (skucfg.SkuAuth, bool) {
	auth := skucfg.SkuAuth{}
	if auth, found := s.authCfg.SkuAuthCfgList[sku]; found {
		return auth, true
	}

	// Iterate over the skus in the map and search for the family sku
	for familySku := range s.authCfg.SkuAuthCfgList {
		if strings.HasPrefix(sku, familySku) {
			auth = s.authCfg.SkuAuthCfgList[familySku]
			return auth, true
		}
	}

	return skucfg.SkuAuth{}, false
}

func (s *server) InitSession(ctx context.Context, request *pbp.InitSessionRequest) (*pbp.InitSessionResponse, error) {
	log.Printf("SPM.InitSessionRequest - Sku:%q", request.Sku)

	// search sku & products
	var auth skucfg.SkuAuth
	var found bool
	if s.authCfg != nil {
		if auth, found = s.findSkuAuth(request.Sku); !found {
			return nil, status.Errorf(codes.NotFound, "unknown sku: %q", request.Sku)
		}
		err := utils.CompareHashAndPassword(auth.SkuAuth, request.SkuAuth)
		if err != nil {
			return nil, status.Errorf(codes.Unauthenticated, "incorrect sku authentication for sku %q", request.Sku)
		}
	} else {
		return nil, status.Errorf(codes.Internal, "authentication config pointer is nil")
	}

	token, err := s.initSku(request.Sku)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to initialize sku %q: %v", request.Sku, err)
	}

	return &pbp.InitSessionResponse{
		SkuSessionToken: token,
		AuthMethods:     auth.Methods,
	}, nil
}

func (s *server) DeriveTokens(ctx context.Context, request *pbp.DeriveTokensRequest) (*pbp.DeriveTokensResponse, error) {
	sku, ok := s.skuManager.GetSku(request.Sku)
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unable to find sku %q. Try calling InitSession first", request.Sku)
	}

	sLabelHi, err := sku.Config.GetAttribute(skucfg.AttrNameSeedSecHi)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "could not fetch seed label %q: %v", skucfg.AttrNameSeedSecHi, err)
	}

	sLabelLo, err := sku.Config.GetAttribute(skucfg.AttrNameSeedSecLo)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "could not fetch seed label %q: %v", skucfg.AttrNameSeedSecLo, err)
	}

	// Build parameter list for all keygens requested.
	var keygenParams []*se.TokenParams
	for _, p := range request.Params {
		params := new(se.TokenParams)

		// Retrieve seed configuration.
		switch p.Seed {
		case pbp.TokenSeed_TOKEN_SEED_HIGH_SECURITY:
			params.Type = se.TokenTypeSecurityHi
			params.SeedLabel = sLabelHi
		case pbp.TokenSeed_TOKEN_SEED_LOW_SECURITY:
			params.Type = se.TokenTypeSecurityLo
			params.SeedLabel = sLabelLo
		case pbp.TokenSeed_TOKEN_SEED_KEYGEN:
			params.Type = se.TokenTypeKeyGen
		default:
			return nil, status.Errorf(codes.InvalidArgument, "invalid key seed requested: %d", p.Seed)
		}

		if p.WrapSeed {
			wmech, err := sku.Config.GetAttribute(skucfg.AttrNameWrappingMechanism)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not get wrapping method for sku %q: %v", request.Sku, err)
			}
			switch wmech {
			case skucfg.WrappingMechanismRSAOAEP:
				params.Wrap = se.WrappingMechanismRSAOAEP
			case skucfg.WrappingMechanismRSAPKCS1:
				params.Wrap = se.WrappingMechanismRSAPCKS
			default:
				return nil, status.Errorf(codes.Internal, "invalid wrapping method %q for sku %q", wmech, request.Sku)
			}

			wkl, err := sku.Config.GetAttribute(skucfg.AttrNameWrappingKeyLabel)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not get wrapping key label for sku %q: %v", request.Sku, err)
			}
			params.WrapKeyLabel = wkl
		} else {
			params.Wrap = se.WrappingMechanismNone
		}

		// Retrieve key size.
		if p.Size == pbp.TokenSize_TOKEN_SIZE_128_BITS {
			params.SizeInBits = 128
		} else if p.Size == pbp.TokenSize_TOKEN_SIZE_256_BITS {
			params.SizeInBits = 256
		} else {
			return nil, status.Errorf(codes.InvalidArgument,
				"invalid key size requested: %d", p.Size)
		}

		// Retrieve key type.
		if p.Type == pbp.TokenType_TOKEN_TYPE_RAW {
			params.Op = se.TokenOpRaw
		} else if p.Type == pbp.TokenType_TOKEN_TYPE_HASHED_OT_LC_TOKEN {
			params.Op = se.TokenOpHashedOtLcToken
		} else {
			return nil, status.Errorf(codes.InvalidArgument, "invalid key type requested: %d", p.Type)
		}

		params.Sku = request.Sku
		params.Diversifier = p.Diversifier

		keygenParams = append(keygenParams, params)
	}

	// Generate the symmetric keys.
	res, err := sku.SeHandle.GenerateTokens(ctx, keygenParams)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "could not generate symmetric key for sku %q: %v", request.Sku, err)
	}

	tokens := make([]*pbp.Token, len(res))
	for i, r := range res {
		wrappedKey := r.WrappedKey

		// Check for second layer of wrapping.
		secondLayer, err := sku.Config.GetAttribute(skucfg.AttrNameSecondLayerWrappingMechanism)
		if err == nil && secondLayer == string(skucfg.SecondLayerWrappingMechanismHPKE) {
			pqPath, err := sku.Config.GetAttribute(skucfg.AttrNameHPKEPQPublicKeyPath)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not get HPKEPQPublicKeyPath for sku %q: %v", request.Sku, err)
			}
			classicalPath, err := sku.Config.GetAttribute(skucfg.AttrNameHPKEClassicalPublicKeyPath)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not get HPKEClassicalPublicKeyPath for sku %q: %v", request.Sku, err)
			}

			pqBytes, err := os.ReadFile(filepath.Join(s.configDir, pqPath))
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not read PQ key: %v", err)
			}
			classicalBytes, err := os.ReadFile(filepath.Join(s.configDir, classicalPath))
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not read classical key: %v", err)
			}

			// Parse Classical Key
			pub, err := x509.ParsePKIXPublicKey(classicalBytes)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not parse classical PKIX public key: %v", err)
			}
			
			var ecdhPub *ecdh.PublicKey
			switch pk := pub.(type) {
			case *ecdsa.PublicKey:
				ecdhPub, err = pk.ECDH()
				if err != nil {
					return nil, status.Errorf(codes.Internal, "could not convert ECDSA to ECDH: %v", err)
				}
			case *ecdh.PublicKey:
				ecdhPub = pk
			case *rsa.PublicKey:
				return nil, status.Errorf(codes.InvalidArgument, "RSA keys are not supported for HPKE hybrid wrapping")
			default:
				return nil, status.Errorf(codes.InvalidArgument, "unsupported classical key type for HPKE: %T", pub)
			}

			// Parse PQ Key
			var pqEnc crypto.Encapsulator
			pqPub, err := x509.ParsePKIXPublicKey(pqBytes)
			if err == nil {
				var ok bool
				pqEnc, ok = pqPub.(crypto.Encapsulator)
				if !ok {
					return nil, status.Errorf(codes.Internal, "PQ public key does not implement crypto.Encapsulator")
				}
			} else {
				// Fallback for raw ML-KEM-1024 key
				pqEnc, err = mlkem.NewEncapsulationKey1024(pqBytes)
				if err != nil {
					return nil, status.Errorf(codes.Internal, "could not parse raw PQ public key (assumed ML-KEM-1024): %v", err)
				}
			}

			hpkeHybridPub, err := hpke.NewHybridPublicKey(pqEnc, ecdhPub)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not create HPKE hybrid public key: %v", err)
			}

			wrappedKey, err = hpke.Seal(hpkeHybridPub, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte("token-seed-wrap"), wrappedKey)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not HPKE seal the token seed: %v", err)
			}
		}

		tokens[i] = &pbp.Token{
			Token:       r.Token,
			WrappedSeed: wrappedKey,
		}
	}

	return &pbp.DeriveTokensResponse{
		Tokens: tokens,
	}, nil
}

// ecdsaSignatureAlgorithmFromHashType returns the x509.SignatureAlgorithm
// corresponding to the given pbcommon.HashType.
func ecdsaSignatureAlgorithmFromHashType(h pbcommon.HashType) x509.SignatureAlgorithm {
	switch h {
	case pbcommon.HashType_HASH_TYPE_SHA256:
		return x509.ECDSAWithSHA256
	case pbcommon.HashType_HASH_TYPE_SHA384:
		return x509.ECDSAWithSHA384
	case pbcommon.HashType_HASH_TYPE_SHA512:
		return x509.ECDSAWithSHA512
	default:
		return x509.UnknownSignatureAlgorithm
	}
}

func mldsaParameterSetFromProto(i pbm.MldsaParameterSets) se.MldsaParameterSet {
	switch i {
	case pbm.MldsaParameterSets_MLDSA_PARAMETER_SETS_MLDSA_44:
		return se.MldsaParameterSet44
	case pbm.MldsaParameterSets_MLDSA_PARAMETER_SETS_MLDSA_65:
		return se.MldsaParameterSet65
	case pbm.MldsaParameterSets_MLDSA_PARAMETER_SETS_MLDSA_87:
		return se.MldsaParameterSet87
	default:
		return se.MldsaParameterSetUnspecified
	}
}

func isMLDSASignatureAlgo(algo x509.SignatureAlgorithm) bool {
	return algo == x509.MLDSA44 || algo == x509.MLDSA65 || algo == x509.MLDSA87
}

// GetCaSubjectKeys retrieves the CA certificate(s) subject keys for a SKU.
func (s *server) GetCaSubjectKeys(ctx context.Context, request *pbp.GetCaSubjectKeysRequest) (*pbp.GetCaSubjectKeysResponse, error) {
	sku, ok := s.skuManager.GetSku(request.Sku)
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unable to find sku %q. Try calling InitSession first", request.Sku)
	}

	// Extract the subject key from each certificate.
	var subjectKeys [][]byte
	for _, label := range request.CertLabels {
		var kl string
		if label == "UDS" {
			kl = "SigningKey/Dice/v0"
		} else if label == "PQ_UDS_44" || label == "PQ_UDS_87" {
			kl = "SigningKey/Dice/Mldsa/v0"
		} else if label == "EXT" {
			kl = "SigningKey/Ext/v0"
		} else {
			return nil, status.Errorf(codes.InvalidArgument, "unsupported certificate label %q", label)
		}

		cert, ok := sku.Certs[kl]
		if !ok {
			emptySK := make([]byte, SubjectKeySize)
			log.Printf("SPM.GetCaSubjectKeys - unable to find cert %q in SKU configuration", kl)
			subjectKeys = append(subjectKeys, emptySK)
			continue
		}

		subjectKeys = append(subjectKeys, cert.SubjectKeyId)
	}

	return &pbp.GetCaSubjectKeysResponse{
		KeyIds: subjectKeys,
	}, nil
}

// GetCaCerts retrieves the CA certificate(s) subject keys for a SKU.
func (s *server) GetCaCerts(ctx context.Context, request *pbp.GetCaCertsRequest) (*pbp.GetCaCertsResponse, error) {
	sku, ok := s.skuManager.GetSku(request.Sku)
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unable to find sku %q. Try calling InitSession first", request.Sku)
	}

	// Retrieve the requested certificates.
	var caCerts []*pbc.Certificate
	for _, label := range request.CertLabels {
		var kl string
		if label == "dice" {
			kl = "SigningKey/Dice/v0"
		} else if label == "dice_mldsa" {
			kl = "SigningKey/Dice/Mldsa/v0"
		} else if label == "ext" {
			kl = "SigningKey/Ext/v0"
		} else if label == "root" {
			kl = "RootCA"
		} else if label == "root_mldsa" {
			kl = "RootCAMldsa"
		} else {
			return nil, status.Errorf(codes.NotFound, "unable to find certificate for key: %q. ", label)
		}

		cert, ok := sku.Certs[kl]
		if !ok {
			return nil, status.Errorf(codes.NotFound, "unable to find certificate %q in SKU configuration.", kl)
		}

		caCerts = append(caCerts, &pbc.Certificate{
			Blob: cert.Raw,
		})
	}

	return &pbp.GetCaCertsResponse{
		Certs: caCerts,
	}, nil
}

// GetStoredTokens retrieves a provisioned token from the SPM's HSM.
func (s *server) GetStoredTokens(ctx context.Context, request *pbp.GetStoredTokensRequest) (*pbp.GetStoredTokensResponse, error) {
	return nil, status.Errorf(codes.Unimplemented, "SPM.GetStoredTokens - unimplemented")
}

func (s *server) EndorseCerts(ctx context.Context, request *pbp.EndorseCertsRequest) (*pbp.EndorseCertsResponse, error) {
	log.Printf("SPM.EndorseCertsRequest - Sku:%q", request.Sku)

	sku, ok := s.skuManager.GetSku(request.Sku)
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unable to find sku %q. Try calling InitSession first", request.Sku)
	}

	wasData := []byte{}
	for _, cert := range request.Bundles {
		if cert.Tbs != nil {
			wasData = append(wasData, cert.Tbs...)
		}
	}
	if len(wasData) == 0 {
		return nil, status.Errorf(codes.InvalidArgument, "no data to endorse")
	}

	wasLabel, err := sku.Config.GetAttribute(skucfg.AttrNameWASKeyLabel)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "could not get WAS key label for sku %q: %v", request.Sku, err)
	}

	// The WASDisable attribute will be removed in a future version of the spm.
	wasDisable, err := sku.Config.GetAttribute(skucfg.AttrNameWASDisable)
	if err != nil {
		wasDisable = "false"
	}

	err = sku.SeHandle.VerifyWASSignature(ctx, se.VerifyWASParams{
		Signature:   request.Signature,
		Data:        wasData,
		Diversifier: request.Diversifier,
		Sku:         request.Sku,
		Seed:        wasLabel,
		LogOnly:     wasDisable == "true",
	})
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "could not verify WAS signature: %v", err)
	}

	rootCert, ok := sku.Certs["RootCA"]
	if !ok {
		return nil, status.Errorf(codes.Internal, "unable to find RootCA cert in SKU configuration for sku %q", request.Sku)
	}

	var certs []*pbp.CertBundle
	for _, bundle := range request.Bundles {
		if bundle.KeyParams == nil {
			return nil, status.Errorf(codes.InvalidArgument, "missing key params")
		}
		if bundle.Tbs == nil {
			return nil, status.Errorf(codes.InvalidArgument, "missing tbs data")
		}

		var kl string
		if bundle.KeyParams.KeyLabel == "UDS" {
			kl = "SigningKey/Dice/v0"
		} else if bundle.KeyParams.KeyLabel == "PQ_UDS_44" ||
			bundle.KeyParams.KeyLabel == "PQ_UDS_87" {
			kl = "SigningKey/Dice/Mldsa/v0"
		} else {
			kl = "SigningKey/Ext/v0"
		}

		keyLabel, err := sku.Config.GetUnsafeAttribute(kl)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "unable to find key label %q associated with KeyLabel %q in SKU configuration: %v", kl, bundle.KeyParams.KeyLabel, err)
		}

		caCert, ok := sku.Certs[kl]
		if !ok {
			return nil, status.Errorf(codes.InvalidArgument, "unable to find cert %q associated with KeyLabel %q in SKU configuration", kl, bundle.KeyParams.KeyLabel)
		}

		switch key := bundle.KeyParams.Key.(type) {
		case *pbc.SigningKeyParams_EcdsaParams:
			sigAlg := ecdsaSignatureAlgorithmFromHashType(key.EcdsaParams.HashType)
			params := se.EndorseCertParams{
				KeyLabel:           keyLabel,
				SignatureAlgorithm: &sigAlg,
				Intermediates: []*x509.Certificate{
					caCert,
				},
				Roots: []*x509.Certificate{
					rootCert,
				},
			}
			cert, err := sku.SeHandle.EndorseCert(ctx, bundle.Tbs, params)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not endorse ECDSA cert for %q: %v", bundle.KeyParams.KeyLabel, err)
			}
			certs = append(certs, &pbp.CertBundle{
				KeyLabel: bundle.KeyParams.KeyLabel,
				Cert: &pbc.Certificate{
					Blob: cert,
				},
			})
		case *pbc.SigningKeyParams_MldsaParams:
			rootCertMldsa, ok := sku.Certs["RootCAMldsa"]
			if !ok {
				rootCertMldsa = rootCert
			}
			params := se.EndorseCertParams{
				KeyLabel: keyLabel,
				MldsaAlgorithm: &se.MldsaParams{
					ParameterSets: mldsaParameterSetFromProto(key.MldsaParams.ParamSets),
				},
				Intermediates: []*x509.Certificate{
					caCert,
				},
				Roots: []*x509.Certificate{
					rootCertMldsa,
				},
			}
			cert, err := sku.SeHandle.EndorseCert(ctx, bundle.Tbs, params)
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not endorse MLDSA cert for %q: %v", bundle.KeyParams.KeyLabel, err)
			}
			certs = append(certs, &pbp.CertBundle{
				KeyLabel: bundle.KeyParams.KeyLabel,
				Cert: &pbc.Certificate{
					Blob: cert,
				},
			})
		default:
			return nil, status.Errorf(codes.Unimplemented, "unsupported key format: %T", key)
		}
	}
	return &pbp.EndorseCertsResponse{
		Certs: certs,
	}, nil
}

func endorsePayload(ctx context.Context, skuName string, sku *skumgr.Sku, keyParams *pbc.SigningKeyParams, data []byte) ([]byte, []byte, error) {
	if keyParams == nil {
		return nil, nil, status.Errorf(codes.InvalidArgument, "missing signing key parameters")
	}

	// Retrieve signing key label.
	keyLabel, err := sku.Config.GetUnsafeAttribute(keyParams.KeyLabel)
	if err != nil {
		return nil, nil, status.Errorf(codes.InvalidArgument, "unable to find key label %q in SKU configuration: %v", keyParams.KeyLabel, err)
	}

	// Sign data payload with the endorsement key and self-verify.
	switch key := keyParams.Key.(type) {
	case *pbc.SigningKeyParams_EcdsaParams:
		sigAlg := ecdsaSignatureAlgorithmFromHashType(key.EcdsaParams.HashType)
		params := se.EndorseCertParams{
			KeyLabel:           keyLabel,
			SignatureAlgorithm: &sigAlg,
		}
		asn1Pubkey, asn1Sig, err := sku.SeHandle.EndorseData(ctx, data, params)
		if err != nil {
			return nil, nil, status.Errorf(codes.Internal, "could not endorse data payload for sku %q: %v", skuName, err)
		}
		pub, err := x509.ParsePKIXPublicKey(asn1Pubkey)
		if err != nil {
			return nil, nil, status.Errorf(codes.Internal, "could not parse public key: %v, asn1: %x", err, asn1Pubkey)
		}
		ecdsaPubKey, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, nil, status.Errorf(codes.Internal, "public key is not an ECDSA key, but %T", pub)
		}

		dataHash := sha256.Sum256(data)
		var sig struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(asn1Sig, &sig); err != nil {
			return nil, nil, status.Errorf(codes.Internal, "could not unmarshal signature: %v, asn1: %x", err, asn1Sig)
		}
		if !ecdsa.Verify(ecdsaPubKey, dataHash[:], sig.R, sig.S) {
			return nil, nil, status.Errorf(codes.Internal, "could not verify signature for hash %x", dataHash[:])
		}
		return asn1Pubkey, asn1Sig, nil
	case *pbc.SigningKeyParams_MldsaParams:
		params := se.EndorseCertParams{
			KeyLabel: keyLabel,
			MldsaAlgorithm: &se.MldsaParams{
				ParameterSets: mldsaParameterSetFromProto(key.MldsaParams.ParamSets),
			},
		}
		asn1Pubkey, sigBytes, err := sku.SeHandle.EndorseData(ctx, data, params)
		if err != nil {
			return nil, nil, status.Errorf(codes.Internal, "could not endorse data payload for sku %q: %v", skuName, err)
		}
		mldsaPubKey, err := se.ParseMLDSA87PublicKeySPKI(asn1Pubkey)
		if err != nil {
			return nil, nil, status.Errorf(codes.Internal, "could not parse MLDSA public key: %v, asn1: %x", err, asn1Pubkey)
		}
		if err := mldsa.Verify(mldsaPubKey, data, sigBytes, nil); err != nil {
			return nil, nil, status.Errorf(codes.Internal, "could not verify MLDSA signature: %v", err)
		}
		return asn1Pubkey, sigBytes, nil
	default:
		return nil, nil, status.Errorf(codes.Unimplemented, "unsupported key format")
	}
}

func (s *server) EndorseData(ctx context.Context, request *pbs.EndorseDataRequest) (*pbs.EndorseDataResponse, error) {
	log.Printf("SPM.EndorseDataRequest - Sku:%q", request.Sku)
	sku, ok := s.skuManager.GetSku(request.Sku)
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unable to find sku %q. Try calling InitSession first", request.Sku)
	}

	asn1Pubkey, asn1Sig, err := endorsePayload(ctx, request.Sku, sku, request.KeyParams, request.Data)
	if err != nil {
		return nil, err
	}

	var pqcPubkey, pqcSig []byte
	if request.PqcKeyParams != nil && sku.Config.HasUnsafeAttribute(request.PqcKeyParams.KeyLabel) {
		pqcPubkey, pqcSig, err = endorsePayload(ctx, request.Sku, sku, request.PqcKeyParams, request.Data)
		if err != nil {
			return nil, err
		}
	}

	return &pbs.EndorseDataResponse{
		Pubkey:       asn1Pubkey,
		Signature:    asn1Sig,
		PqcPubkey:    pqcPubkey,
		PqcSignature: pqcSig,
	}, nil
}

func (s *server) VerifyDeviceData(ctx context.Context, request *pbs.VerifyDeviceDataRequest) (*pbs.VerifyDeviceDataResponse, error) {
	log.Printf("SPM.VerifyDeviceDataRequest - Sku:%q", request.DeviceData.Sku)
	sku, ok := s.skuManager.GetSku(request.DeviceData.Sku)
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unable to find sku %q. Try calling InitSession first", request.DeviceData.Sku)
	}

	// Unpack the perso blob.
	persoBlob, err := ate.UnpackPersoBlob(request.DeviceData.PersoTlvData)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "failed to unpack perso blob: %v", err)
	}

	// Validate the device ID.
	if err := validators.ValidateDeviceId(request.DeviceData.DeviceId); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "device ID is invalid: %v", err)
	}

	rootCert, ok := sku.Certs["RootCA"]
	if !ok {
		return nil, status.Errorf(codes.Internal, "unable to find RootCA cert in SKU configuration for sku %q", request.DeviceData.Sku)
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	if rootMldsaCert, ok := sku.Certs["RootCAMldsa"]; ok {
		roots.AddCert(rootMldsaCert)
	}

	udsICA, ok := sku.Certs["SigningKey/Dice/v0"]
	if !ok {
		return nil, status.Errorf(codes.Internal, "unable to find UDS ICA cert in SKU configuration for sku %q", request.DeviceData.Sku)
	}
	diceIntermediates := x509.NewCertPool()
	diceIntermediates.AddCert(udsICA)

	if udsMldsaICA, ok := sku.Certs["SigningKey/Dice/Mldsa/v0"]; ok {
		diceIntermediates.AddCert(udsMldsaICA)
	}

	// EXT ICA is optional. It is used in non-DICE certificate chains.
	extIntermediates := x509.NewCertPool()
	extICA, ok := sku.Certs["SigningKey/Ext/v0"]
	if ok {
		extIntermediates.AddCert(extICA)
	}

	certChainDiceLeaf, err := sku.Config.GetUnsafeAttribute(skucfg.AttrNameCertChainDiceLeaf)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "unable to get cert chain dice leaf for sku %q: %v", request.DeviceData.Sku, err)
	}

	if len(persoBlob.X509Certs) != sku.Config.CertCountX509 {
		x509CertLabels := []string{}
		for _, cert := range persoBlob.X509Certs {
			x509CertLabels = append(x509CertLabels, cert.KeyLabel)
		}
		return nil, status.Errorf(codes.InvalidArgument, "expected %d X509 certificates, got %d: %v", sku.Config.CertCountX509, len(persoBlob.X509Certs), x509CertLabels)
	}
	if len(persoBlob.CwtCerts) != sku.Config.CertCountCWT {
		cwtCertLabels := []string{}
		for _, cert := range persoBlob.CwtCerts {
			cwtCertLabels = append(cwtCertLabels, cert.KeyLabel)
		}
		return nil, status.Errorf(codes.InvalidArgument, "expected %d CWT certificates, got %d: %v", sku.Config.CertCountCWT, len(persoBlob.CwtCerts), cwtCertLabels)
	}

	diceCerts := []*x509.Certificate{}
	diceNames := []string{}
	extCerts := []*x509.Certificate{}
	extNames := []string{}
	for _, cert := range persoBlob.X509Certs {
		certObj, err := x509.ParseCertificate(cert.Cert)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "failed to parse certificate %q: %v", cert.KeyLabel, err)
		}
		certObj.UnhandledCriticalExtensions = nil

		// DICE certificate chains are composed based on the certChainDiceLeaf configuration:
		// - If certChainDiceLeaf is "UDS": The chain is Root CA -> UDS ICA -> UDS (leaf)
		// - If certChainDiceLeaf is "CDI_0": The chain is Root CA -> UDS ICA -> UDS -> CDI_0 (leaf)
		// - If certChainDiceLeaf is "CDI_1": The chain is Root CA -> UDS ICA -> UDS -> CDI_0 -> CDI_1 (leaf)
		// The leaf certificate is added to diceCerts for verification, while intermediate
		// certificates are added to the diceIntermediates pool.
		switch cert.KeyLabel {
		case "UDS":
			if certChainDiceLeaf == "UDS" {
				diceCerts = append(diceCerts, certObj)
				diceNames = append(diceNames, cert.KeyLabel)
			} else {
				diceIntermediates.AddCert(certObj)
			}
		case "PQ_UDS_44", "PQ_UDS_87":
			diceCerts = append(diceCerts, certObj)
			diceNames = append(diceNames, cert.KeyLabel)
		case "CDI_0":
			if certChainDiceLeaf == "CDI_0" {
				diceCerts = append(diceCerts, certObj)
				diceNames = append(diceNames, cert.KeyLabel)
			} else if certChainDiceLeaf == "CDI_1" {
				diceIntermediates.AddCert(certObj)
			}
		case "CDI_1":
			if certChainDiceLeaf == "CDI_1" {
				diceCerts = append(diceCerts, certObj)
				diceNames = append(diceNames, cert.KeyLabel)
			} else {
				return nil, status.Errorf(codes.InvalidArgument, "CDI_1 certificate %q is not expected for this SKU %q", cert.KeyLabel, request.DeviceData.Sku)
			}
		default:
			// If the certificate key label is not one of the DICE certificates,
			// assume it is an EXT leaf certificate.
			// The certificate chain is Root CA -> EXT ICA -> EXT (leaf)
			extCerts = append(extCerts, certObj)
			extNames = append(extNames, cert.KeyLabel)
		}
	}

	// Verify the EXT certificate chains.
	if len(extCerts) > 0 {
		for i, ext := range extCerts {
			_, err := ext.Verify(x509.VerifyOptions{
				Roots:         roots,
				Intermediates: extIntermediates,
			})
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "%q certificate chain is invalid: %v", extNames[i], err)
			}
		}
	}

	// Verify the DICE certificate chain.
	for i, cert := range diceCerts {
		// Only verify if the signature algorithm is supported by Go's x509 library.
		// MLDSA certificates will have an UnknownSignatureAlgorithm or an MLDSA signature algorithm.
		if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm || isMLDSASignatureAlgo(cert.SignatureAlgorithm) {
			// For MLDSA, we verify the signature using the HSM.
			// We assume the issuer is the MLDSA DICE CA (UDS ICA).
			keyLabel, err := sku.Config.GetUnsafeAttribute("SigningKey/Dice/Mldsa/v0")
			if err != nil {
				return nil, status.Errorf(codes.Internal, "could not get HSM label for SigningKey/Dice/Mldsa/v0: %v", err)
			}
			if err := sku.SeHandle.VerifyMLDSASignature(ctx, keyLabel, cert.RawTBSCertificate, cert.Signature); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "%q MLDSA certificate verification failed: %v", diceNames[i], err)
			}
			continue
		}
		_, err := cert.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: diceIntermediates,
		})
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "%q certificate chain is invalid: %v", diceNames[i], err)
		}
	}

	// Verify the hash of all certificates written to flash on the DUT.
	// Note: we skip the hash check, and print a warning, if the expected hash is all zeros.
	if request.HashType != pbcommon.HashType_HASH_TYPE_SHA256 {
		return nil, status.Errorf(codes.InvalidArgument, "only support SHA256 certificates hash type")
	}
	zeroSlice := make([]byte, 32)
	if !bytes.Equal(request.CertsHash, zeroSlice) {
		certHasher := sha256.New()
		// Push CWT certs into the hash.
		for _, label := range sku.Config.DutCwtCertHashOrder {
			for _, cert := range persoBlob.CwtCerts {
				if label == cert.KeyLabel {
					certHasher.Write(cert.Cert)
					break
				}
			}
		}
		// Push X.509 certs into the hash.
		for _, label := range sku.Config.DutX509CertHashOrder {
			for _, cert := range persoBlob.X509Certs {
				if label == cert.KeyLabel {
					certHasher.Write(cert.Cert)
					break
				}
			}
		}
		for _, seed := range persoBlob.Seeds {
			// Currently only DevSeed seed objects are pushed to the hash.
			// Generic seeds are not currently hashed.
			if seed.Type == ate.PersoObjectTypeDevSeed {
				certHasher.Write(seed.Raw)
			}
		}
		certsHash := certHasher.Sum(nil)
		slices.Reverse(certsHash) // The DUT produces the hash in little endian order.

		if !bytes.Equal(certsHash, request.CertsHash) {
			log.Printf("Expected hash: %x\n", request.CertsHash)
			log.Printf("Actual   hash: %x\n", certsHash)
			return nil, status.Errorf(codes.InvalidArgument, "certificates hash is invalid")
		}
	} else {
		log.Printf("SPM.VerifyDeviceData - Sku: %q - skipped certificates hash check", request.DeviceData.Sku)
	}

	return &pbs.VerifyDeviceDataResponse{}, nil
}

// GetOwnerFwBootMessage retrieves the owner firmware boot message for a SKU.
func (s *server) GetOwnerFwBootMessage(ctx context.Context, request *pbp.GetOwnerFwBootMessageRequest) (*pbp.GetOwnerFwBootMessageResponse, error) {
	sku, ok := s.skuManager.GetSku(request.Sku)
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unable to find sku %q. Try calling InitSession first", request.Sku)
	}

	msg, err := sku.Config.GetAttribute(skucfg.AttrNameOwnerFirmwareBootMessage)
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "could not fetch owner firmware boot message for sku %q: %v", request.Sku, err)
	}

	return &pbp.GetOwnerFwBootMessageResponse{
		BootMessage: msg,
	}, nil
}
